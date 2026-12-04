import assert from "node:assert/strict";
import test from "node:test";
import { database, createWorkspace } from "../src/store.mjs";
import { migrate } from "../hosted/db.mjs";
import { dispatch } from "../api/buoy.js";

test("eleventh repository requires an unchanged owner-approved preview and a paid invoice", async t => {
  const db = await database();
  t.after(() => db.close());
  await migrate(db);
  const workspace = await createWorkspace(db, "Sandbox");
  await db.query("INSERT INTO customers VALUES ($1,'cus_test')", [workspace.id]);
  const env = { BUOY_PUBLIC_ORIGIN:"https://example.org", BUOY_STRIPE_MODE:"test",
    BUOY_STRIPE_KEY:"sk_test_demo", BUOY_STRIPE_WEBHOOK_SECRET:"whsec_demo",
    BUOY_STRIPE_PRICE:"price_base", BUOY_STRIPE_EXTRA_PRICE:"price_extra" };
  let due = 175;
  let extraItems = [];
  const baseItem = {id:"si_base",quantity:1,price:{id:"price_base",unit_amount:2900,currency:"usd",recurring:{interval:"month"}}};
  const mutations = [];
  const transport = async (url, options) => {
    if (url.includes("/subscriptions?")) return Response.json({data:[{id:"sub_demo",status:"active",
      items:{data:[baseItem, ...extraItems]}}]});
    if (url.endsWith("/prices/price_extra")) return Response.json({currency:"usd",unit_amount:300,recurring:{interval:"month",interval_count:1,usage_type:"licensed"}});
    if (url.endsWith("/invoices/create_preview")) {
      assert.equal(options.body.get("subscription_details[items][0][quantity]"), "1");
      return Response.json({amount_due:due,currency:"usd"});
    }
    if (url.endsWith("/subscriptions/sub_demo")) {
      mutations.push(options.headers["Idempotency-Key"]);
      if (options.body.get("items[0][deleted]") === "true") {
        assert.equal(options.body.get("proration_behavior"), "none");
        assert.equal(options.body.get("items[0][id]"), "si_extra");
        extraItems = [];
        return Response.json({id:"sub_demo", items:{data:[baseItem]}});
      }
      extraItems = [{id:"si_extra",quantity:1,price:{id:"price_extra"}}];
      assert.equal(options.body.get("items[0][price]"), "price_extra");
      assert.equal(options.body.get("proration_behavior"), "always_invoice");
      return Response.json({id:"sub_demo",latest_invoice:{id:"in_fixture",status:"paid",amount_due:due,currency:"usd"}});
    }
    throw Error("Unexpected Stripe call");
  };
  const call = (path, body, key = workspace.keys.admin) => dispatch(new Request(env.BUOY_PUBLIC_ORIGIN+"/v1/"+path,
    {method:"POST",headers:{authorization:"Bearer "+key},body:JSON.stringify(body)}),db,env,transport);
  const input = n => ({repository:"test/repo-"+n,recipient:"alerts@example.org"});
  for (let n=1;n<=10;n++) assert.equal((await call("monitor",input(n))).status,201);
  assert.equal((await call("monitor",input(11))).status,409);
  assert.equal((await call("monitor/quote",input(11),workspace.keys.read)).status,403);
  const quote = await (await call("monitor/quote",input(11))).json();
  assert.deepEqual([quote.current,quote.revised,quote.due],[2900,3200,175]);
  due++;
  assert.equal((await call("monitor/approve",{id:quote.id})).status,409);
  assert.equal(mutations.length,0);
  const next = await (await call("monitor/quote",input(11))).json();
  const result = await call("monitor/approve",{id:next.id});
  assert.equal(result.status,201);
  const enrolled = await result.json();
  assert.equal(enrolled.invoice,"in_fixture");
  assert.equal((await call("monitor/approve",{id:next.id})).status,409);
  assert.equal(mutations.length,1);
  assert.equal((await db.query("SELECT count(*)::int AS n FROM monitors")).rows[0].n,11);
  const disconnect = () => dispatch(new Request(env.BUOY_PUBLIC_ORIGIN+"/v1/monitor", {
    method:"DELETE", headers:{authorization:"Bearer "+workspace.keys.admin},
    body:JSON.stringify({id:enrolled.id})
  }),db,env,transport);
  assert.equal((await disconnect()).status,200);
  assert.equal((await disconnect()).status,200);
  assert.equal(mutations.length,2);
  assert.equal((await db.query("SELECT count(*)::int AS n FROM monitors")).rows[0].n,10);
});
