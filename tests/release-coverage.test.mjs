import test from "node:test";
import assert from "node:assert/strict";
import { dispatch } from "../api/buoy.js";
import { migrate } from "../hosted/db.mjs";
import { database, createWorkspace } from "../src/store.mjs";
import { enroll, markOverdue } from "../hosted/monitor.mjs";

test("deployment receipts, matching historical scans, grace, isolation and alert delivery", async t => {
  const db = await database();
  t.after(() => db.close());
  await migrate(db);
  const org = await createWorkspace(db, "coverage");
  await db.query("INSERT INTO monitoring_trials(workspace) VALUES($1)", [org.id]);
  const repository = "sample/app";
  const { key } = await enroll(db, org.id, repository, "test@example.org", 2);
  const env = { BUOY_PUBLIC_ORIGIN:"https://example.org", BUOY_TRIALS_ENABLED:"1", CRON_SECRET:"cron", BUOY_HISTORY_DAYS:"30", RESEND_API_KEY:"test", BUOY_MAIL_FROM:"test@example.org" };
  const mail = [];
  const send = async (url, opts) => {
    assert.equal(url, "https://api.resend.com/emails");
    mail.push(JSON.parse(opts.body));
    return Response.json({});
  };
  const request = (path, token, body) => dispatch(new Request("https://example.org/v1/monitor/" + path, {
    method: body ? "POST" : "GET", headers: { authorization: "Bearer " + token }, body: JSON.stringify(body)
  }), db, env, send);
  const receipt = (revision, extra = {}) => request("runs", key, { repository, revision, kind:"deployment", environment:"production",status:"success", ...extra });
  const scan = (run, revision, extra = {}) => request("runs", key, { repository, run, revision, attempt:1, version:"0.1.0",status:"success",inventory:{version:1,adapter:"buoy-static-v1",coverage:{analyzed:1,unsupported:0,excluded:0,skipped:[]},findings:[]}, ...extra });
  const tick = async () => assert.equal((await request("deliver","cron")).status,200);
  const first = "a".repeat(40), next = "b".repeat(40);
  assert.equal((await receipt(first, {repository:"sample/other"})).status,403);
  assert.equal((await receipt(first, {environment:"preview"})).status,422);
  assert.equal((await receipt(first, {status:"failed"})).status,422);
  assert.deepEqual(await (await receipt(first)).json(), {revision:first,covered:false});
  await tick();
  assert.equal(mail.length,0);
  assert.equal((await scan(4, first, {status:"failed"})).status,200);
  assert.equal((await scan(6,next)).status,200);
  assert.equal((await (await receipt(next)).json()).covered,true);
  await db.query("UPDATE monitor_coverage SET deployed=now()-interval '16 minutes'");
  await receipt(first);
  await tick();
  await tick();
  assert.equal(mail.filter(x=>x.text.includes("to production")).length,1);
  assert.ok(mail.some(x=>x.text.includes(first)));
  assert.equal((await scan(5,first,{inventory:{}})).status,422);
  assert.equal((await (await scan(5,first)).json()).historical,true);
  assert.equal((await (await receipt(first)).json()).covered,true);
  assert.equal(Number((await db.query("SELECT run FROM monitors")).rows[0].run),6);
  const third = "c".repeat(40);
  await receipt(third);
  await db.query("UPDATE monitor_coverage SET deployed=now()-interval '16 minutes' WHERE revision=$1", [third]);
  await markOverdue(db);
  assert.equal((await db.query("SELECT id FROM monitor_mail WHERE event=$1 AND sent IS NULL", ["deployment/" + third])).rows.length,1);
  await scan(7,third);
  await tick();
  assert.equal(mail.filter(x=>x.text.includes("to production")).length,1);
  const overview = await dispatch(new Request("https://example.org/v1/monitor", {
    headers:{authorization:"Bearer " + org.keys.admin}
  }),db,env,send);
  assert.equal((await overview.json())[0].deployments_without_scan,0);

  const inherited = depth => ({
    version: 1, adapter: "buoy-static-v1", findings: [],
    coverage: {
      analyzed: 1, unsupported: 0, excluded: 0, skipped: [],
      dependencies: { ecosystem: "npm", depth, packages: 1, analyzed: 1 },
    },
  });
  const fourth = "d".repeat(40), fifth = "e".repeat(40);
  assert.equal((await scan(8, fourth, { inventory: inherited(4) })).status, 200);
  assert.equal((await (await receipt(fifth)).json()).covered, false);
  for (const extra of [
    {},
    { inventory: inherited(3) },
    { inventory: { ...inherited(4), coverage: {
      ...inherited(4).coverage, skipped: [{ file: "node_modules/pkg/index.js", reason: "syntax error" }],
    } } },
  ]) {
    assert.equal((await scan(9, fifth, extra)).status, 422);
    assert.equal((await (await receipt(fifth)).json()).covered, false);
    assert.equal(Number((await db.query("SELECT run FROM monitors")).rows[0].run), 8);
  }
  assert.equal((await scan(9, fifth, { inventory: inherited(4) })).status, 200);
  assert.equal((await (await receipt(fifth)).json()).covered, true);
});
