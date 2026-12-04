import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { database, createWorkspace } from "../src/store.mjs";
import { api } from "../src/service.mjs";

test("Postgres workspace isolation, durable history, scope, idempotency and invalid refresh", async (t) => {
  const directory = mkdtempSync(join(tmpdir(), "buoy-postgres-"));
  let db = await database(directory);
  t.after(async () => {
    await db.close();
    rmSync(directory, { force: true, recursive: true });
  });
  const a = await createWorkspace(db, "A"),
    b = await createWorkspace(db, "B");
  const inventory = {
    version: 1,
    adapter: "buoy-static-v1",
    coverage: { analyzed: 1, excluded: 0, unsupported: 0, skipped: [] },
    findings: [],
  };
  const data = { repository: "sample", revision: "abc", inventory };
  const call = (key, path, body) =>
    api(db)(
      new Request("http://localhost" + path, {
        method: body ? "POST" : "GET",
        headers: { authorization: "Bearer " + key },
        body: body ? JSON.stringify(body) : undefined,
      }),
    );
  assert.equal((await call("invalid", "/v1/repositories")).status, 401);
  assert.equal((await call(a.keys.read, "/v1/scans", data)).status, 403);
  const saved = await call(a.keys.write, "/v1/scans", data);
  assert.equal(saved.status, 201);
  const { id } = await saved.json();
  assert.equal(
    (await (await call(a.keys.write, "/v1/scans", data)).json()).id,
    id,
  );
  assert.equal((await call(b.keys.read, "/v1/scans/" + id)).status, 404);
  assert.deepEqual(
    await (await call(b.keys.read, "/v1/repositories")).json(),
    [],
  );
  inventory.coverage.analyzed++;
  assert.equal((await call(a.keys.write, "/v1/scans", data)).status, 409);
  inventory.coverage.skipped.push({ file: "a.ts", reason: "syntax error" });
  assert.equal((await call(a.keys.write, "/v1/scans", data)).status, 422);
  await db.close();
  db = await database(directory);
  assert.equal(
    (await (await call(a.keys.read, "/v1/scans/" + id)).json()).coverage
      .analyzed,
    1,
  );
  assert.equal(
    (await (await call(a.keys.read, "/v1/repositories/sample/history")).json())
      .length,
    1,
  );
});
test("TLS assessment constrains names, ports, DNS answers and does not connect to mixed private/public answers", async () => {
  const { assessHost, publicIPv4 } = await import("../src/tls.mjs");
  assert.equal(publicIPv4("1.1.1.1"), true);
  for (const ip of [
    "::1",
    "127.0.0.1",
    "10.0.0.1",
    "169.254.169.254",
    "100.65.1.2",
    "224.0.0.1",
  ])
    assert.equal(publicIPv4(ip), false);
  assert.throws(
    () => assessHost("example.org:22", ["example.org"]),
    /authorized/,
  );
  await assert.rejects(
    assessHost(
      "example.org",
      ["example.org"],
      async () => ["1.1.1.1", "127.0.0.1"],
      () => assert.fail("connection attempted"),
    ),
    /Public IPv4/,
  );
});
test("real scanner sync, retrieval, algorithm filter, findings and CBOM export", async (t) => {
  const { writeFileSync } = await import("node:fs");
  const { sync } = await import("../src/sync.mjs");
  const directory = mkdtempSync(join(tmpdir(), "buoy-sync-"));
  const db = await database();
  t.after(async () => {
    await db.close();
    rmSync(directory, { recursive: true, force: true });
  });
  const account = await createWorkspace(db, "Demo"),
    dispatch = api(db);
  const transport = (url, init) => dispatch(new Request(url, init));
  writeFileSync(
    join(directory, "index.js"),
    "import c from 'crypto'; c.createHash('sha256')",
  );
  const { id } = await sync(
    directory,
    "sample",
    "abc",
    { BUOY_WRITE_KEY: account.keys.write },
    transport,
  );
  const read = async (path) =>
    (
      await dispatch(
        new Request("http://localhost" + path, {
          headers: { authorization: "Bearer " + account.keys.read },
        }),
      )
    ).json();
  assert.equal((await read("/v1/findings?algorithm=sha256")).length, 1);
  assert.equal((await read("/v1/findings?algorithm=md5")).length, 0);
  assert.equal((await read("/v1/algorithms"))[0].algorithm, "sha256");
  assert.equal(
    (await read("/v1/exports/" + id + "?format=cbom")).bomFormat,
    "CycloneDX",
  );
});
test("sandbox billing role boundaries and signature verification", async (t) => {
  const { billing } = await import("../src/billing.mjs");
  const { createHmac } = await import("node:crypto");
  const db = await database();
  t.after(() => db.close());
  const org = await createWorkspace(db, "Example");
  const config = {
    key: "sk_test_fixture",
    secret: "whsec_fixture",
    price: "price_fixture",
    returnUrl: "http://localhost:4173/",
  };
  const payments = billing(config, async (url) =>
    Response.json(
      url.endsWith("/customers")
        ? { id: "cus_example" }
        : { url: "https://checkout.stripe.com/test" },
    ),
  );
  assert.equal(billing({ ...config, key: "sk_live_fixture" }), null);
  const dispatch = api(db, { payments });
  const start = (scope) =>
    dispatch(
      new Request("http://localhost/v1/billing/checkout", {
        method: "POST",
        headers: { authorization: "Bearer " + org.keys[scope] },
      }),
    );
  assert.equal((await start("write")).status, 403);
  assert.equal((await start("admin")).status, 200);
  const payload = JSON.stringify({
    id: "evt_example",
    type: "customer.subscription.updated",
    livemode: false,
  });
  await assert.rejects(
    payments.webhook(db, payload, "t=1,v1=bad"),
    /signature/,
  );
  const now = Math.floor(Date.now() / 1000),
    sig = createHmac("sha256", config.secret)
      .update(now + "." + payload)
      .digest("hex");
  for (let i = 0; i < 2; i++)
    await payments.webhook(db, payload, "t=" + now + ",v1=" + sig);
  assert.equal(
    (await db.query("select count(*)::int as n from billing_events")).rows[0].n,
    1,
  );
});
test("CBOM round-trip retains imported evidence independently of static observations", async (t) => {
  const db = await database();
  t.after(() => db.close());
  const org = await createWorkspace(db, "CBOM"),
    other = await createWorkspace(db, "Other");
  const { cbom } = await import("../src/exports.mjs");
  const bom = cbom({
    findings: [{ library: "hashlib", algorithm: "sha256", purpose: "digest" }],
  });
  const dispatch = api(db);
  const req = (key, path, body) =>
    dispatch(
      new Request("http://localhost" + path, {
        method: body ? "POST" : "GET",
        headers: { authorization: "Bearer " + key },
        body: body && JSON.stringify(body),
      }),
    );
  const result = await req(org.keys.write, "/v1/cboms", bom);
  assert.equal(result.status, 201);
  const { id } = await result.json();
  assert.equal(
    (await (await req(org.keys.write, "/v1/cboms", bom)).json()).id,
    id,
  );
  assert.equal((await req(other.keys.read, "/v1/cboms/" + id)).status, 404);
  const imported = await (await req(org.keys.read, "/v1/cboms/" + id)).json();
  assert.equal(imported.components.length, 2);
  assert.deepEqual(await (await req(org.keys.read, "/v1/findings")).json(), []);
});
