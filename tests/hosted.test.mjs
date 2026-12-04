import test from "node:test";
import assert from "node:assert/strict";
import { database, createWorkspace } from "../src/store.mjs";
import { migrate } from "../hosted/db.mjs";
import { dispatch } from "../api/buoy.js";
import { createHash } from "node:crypto";

test("paid monitoring handles baseline, change, retry, revert, failed and missed scans, expiry and deletion", async (t) => {
  const db = await database();
  t.after(() => db.close());
  await migrate(db);
  const org = await createWorkspace(db, "test"),
    other = await createWorkspace(db, "other");
  await db.query("INSERT INTO customers VALUES($1,'cus_test')", [org.id]);
  const env = {
    BUOY_HISTORY_DAYS: "30",
    BUOY_REPOSITORY_LIMIT: "1",
    BUOY_PUBLIC_ORIGIN: "https://example.org",
    BUOY_STRIPE_MODE: "test",
    BUOY_STRIPE_KEY: "sk_test_example",
    BUOY_STRIPE_WEBHOOK_SECRET: "whsec_example",
    BUOY_STRIPE_PRICE: "price_test",
    CRON_SECRET: "cron-test",
    RESEND_API_KEY: "test",
    BUOY_MAIL_FROM: "alerts@example.org",
  };
  let status = "active";
  const mail = [];
  const transport = async (url, options) => {
    if (url.includes("subscriptions?"))
      return Response.json({ data: [{ status }] });
    if (url === "https://api.resend.com/emails") {
      mail.push(JSON.parse(options.body));
      return Response.json({ id: "example" });
    }
    throw Error("Unexpected provider request");
  };
  const call = (method, path, key, body) =>
    dispatch(
      new Request(env.BUOY_PUBLIC_ORIGIN + path, {
        method,
        headers: { authorization: "Bearer " + key },
        body: body && JSON.stringify(body),
      }),
      db,
      env,
      transport,
    );
  const repo = "example/app";
  const created = await call("POST", "/v1/monitor", org.keys.admin, {
    repository: repo,
    recipient: "owner@example.org",
  });
  assert.equal(created.status, 201);
  const { key, id } = await created.json();
  const report = {
    version: 1,
    adapter: "buoy-static-v1",
    findings: [],
    coverage: { analyzed: 1, unsupported: 0, excluded: 0, skipped: [] },
  };
  const finding = {
    id: "a".repeat(64),
    file: "src/demo.ts",
    line: 2,
    library: "crypto",
    method: "randomBytes",
    algorithm: null,
    purpose: "random byte generation",
    evidence: "static call",
  };
  const run = (n, data = {}) =>
    call("POST", "/v1/monitor/runs", key, {
      repository: repo,
      run: n,
      attempt: 1,
      version: "0.1.0",
      revision: createHash("sha1").update(String(n)).digest("hex"),
      status: "success",
      inventory: report,
      ...data,
    });
  const tick = () => call("GET", "/v1/monitor/deliver", env.CRON_SECRET);
  assert.equal((await run(1, { repository: "other/repo" })).status, 403);
  assert.equal((await (await run(1)).json()).baseline, true);
  const changed = { inventory: { ...report, findings: [finding] } };
  await run(2, changed);
  await run(2, changed);
  await tick();
  assert.equal(mail.length, 1);
  assert.match(mail[0].text, /Added · Application source/);
  await run(3);
  await run(4, { status: "failed" });
  await tick();
  assert.equal(mail.length, 3);
  assert.match(mail[1].text, /Removed/);
  await db.query("UPDATE monitors SET due=now()-interval '1 hour'");
  await tick();
  await tick();
  assert.equal(mail.length, 4);
  await run(5);
  await tick();
  assert.equal(mail.length, 4);
  assert.deepEqual(
    await (await call("GET", "/v1/monitor", other.keys.admin)).json(),
    [],
  );
  status = "past_due";
  assert.equal((await run(6)).status, 402);
  status = "active";
  assert.equal((await run(6)).status, 200);
  await call("DELETE", "/v1/monitor", org.keys.admin, { id });
  assert.equal((await run(7)).status, 403);
  assert.equal((await db.query("SELECT id FROM reports")).rows.length, 0);
});

test("JS and TS accept literal NUL in a string without treating arbitrary binary as source", async (t) => {
  const { writeFileSync, mkdtempSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { scan } = await import("../src/inventory.mjs");
  const dir = mkdtempSync(join(tmpdir(), "buoy-syntax-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, "literal.ts"), 'const value="a\0b";');
  writeFileSync(join(dir, "binary.ts"), Buffer.from([0xff, 0x0, 0x1]));
  const report = scan(dir);
  assert.equal(report.coverage.analyzed, 1);
  assert.deepEqual(report.coverage.skipped, [
    { file: "binary.ts", reason: "binary source" },
  ]);
});

test("live billing verifies event mode and idempotency before recording payment events", async (t) => {
  const { billing } = await import("../src/billing.mjs");
  const { createHmac } = await import("node:crypto");
  const db = await database();
  t.after(() => db.close());
  const cfg = {
    mode: "live",
    key: "sk_live_fixture",
    price: "price_fixture",
    secret: "whsec_fixture",
    returnUrl: "https://example.org/",
  };
  assert.equal(billing({ ...cfg, returnUrl: "http://example.org/" }), null);
  assert.equal(billing({ ...cfg, key: "sk_test_fixture" }), null);
  assert.equal(billing({ ...cfg, key: "rk_test_fixture" }), null);
  assert.ok(billing({ ...cfg, key: "rk_live_fixture" }));
  const payments = billing(cfg);
  const event = (live) => {
    const now = Math.floor(Date.now() / 1000),
      body = JSON.stringify({
        id: "evt_example",
        type: "invoice.paid",
        livemode: live,
      });
    const sig = createHmac("sha256", cfg.secret)
      .update(now + "." + body)
      .digest("hex");
    return payments.webhook(db, body, "t=" + now + ",v1=" + sig);
  };
  await assert.rejects(event(false), /mode mismatch/);
  await event(true);
  await event(true);
  assert.equal(
    (await db.query("SELECT id FROM billing_events")).rows.length,
    1,
  );
});

test("no-card pilot trial starts once, expires and isolates workspace access", async (t) => {
  const db = await database();
  t.after(() => db.close());
  await migrate(db);
  const org = await createWorkspace(db, "trial");
  const env = { BUOY_PUBLIC_ORIGIN: "https://example.org", BUOY_TRIALS_ENABLED: "1" };
  const call = (key, path, method = "GET", body) => dispatch(
    new Request(env.BUOY_PUBLIC_ORIGIN + path, {
      method, headers: { authorization: "Bearer " + key }, body: body && JSON.stringify(body),
    }), db, env, () => { throw Error("A no-card trial must not contact Stripe"); },
  );
  const start = () => call(org.keys.admin, "/v1/billing/trial", "POST");
  assert.equal((await call(org.keys.read, "/v1/billing/trial", "POST")).status, 403);
  assert.equal((await (await call(org.keys.admin, "/v1/billing/status")).json()).plan, "eligible");
  const first = await (await start()).json();
  assert.equal(first.plan, "trial");
  assert.equal((await (await start()).json()).expiresAt, first.expiresAt);
  const enrollRepo = (n) => call(org.keys.admin, "/v1/monitor", "POST", {
    repository: "example/repo-" + n, recipient: "trial@example.org",
  });
  for (let n = 1; n <= 10; n++) assert.equal((await enrollRepo(n)).status, 201);
  assert.equal((await enrollRepo(11)).status, 409);
  await db.query("UPDATE monitoring_trials SET expires_at=now()-interval '1 minute' WHERE workspace=$1", [org.id]);
  assert.equal((await (await call(org.keys.admin, "/v1/billing/status")).json()).plan, "expired");
  assert.equal((await start()).status, 409);
  assert.equal((await enrollRepo(11)).status, 402);
  assert.equal((await db.query("SELECT customer FROM customers")).rows.length, 0);
});

test("production billing requires sign-in and isolates trials by account", async t => {
  const db = await database();
  t.after(() => db.close());
  await migrate(db);
  const pilot = await createWorkspace(db, "legacy workspace");
  const env = { VERCEL_ENV:"production", BUOY_PUBLIC_ORIGIN:"https://example.org", BUOY_TRIALS_ENABLED:"1" };
  const status = "/v1/billing/status", trial = "/v1/billing/trial";
  const proof = "Buoy claim." + "a".repeat(43);
  const call = (path,method,authorization,principal) => dispatch(new Request(env.BUOY_PUBLIC_ORIGIN+path,{method,headers:{authorization}}),db,env,async url=>{
    assert.equal(url,"https://bluejetty.ai/buoy/v1/identity/verify");
    return Response.json(principal || {},{status:principal ? 200 : 401});
  });
  for (const path of [trial,"/v1/billing/checkout","/v1/billing/portal","/v1/monitor/approve"]) {
    assert.equal((await call(path,"POST","Bearer "+pilot.keys.admin)).status,401);
  }
  assert.equal((await call(status,"GET",proof)).status,401);
  assert.equal((await call(status,"GET",proof,{sub:"alice",method:"POST",path:status})).status,403);
  assert.equal((await call(trial,"POST",proof,{sub:"alice",method:"POST",path:trial})).status,200);
  for (const [sub,plan] of [["alice","trial"],["bob","eligible"]]) {
    assert.equal((await (await call(status,"GET",proof,{sub,method:"GET",path:status})).json()).plan,plan);
  }
});
