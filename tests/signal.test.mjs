import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { database, createWorkspace } from "../src/store.mjs";
import { localSignal } from "../src/signal-http.mjs";
import { catalog } from "../src/advisories.mjs";
import { currentCatalog, initializeSignal, publish } from "../src/signal.mjs";
import { api } from "../src/service.mjs";
import { readiness } from "../src/readiness.mjs";
import { configuration } from "../src/configuration.mjs";
import { analyze } from "../src/analyze.mjs";

const fixture = JSON.parse(
  readFileSync(new URL("../examples/etag/inventory.json", import.meta.url)),
);
test("bundled guidance seeds consecutive revisions and preserves editor changes", async t => {
  const db = await database();
  t.after(() => db.close());
  await initializeSignal(db);
  const active = async id => (await currentCatalog(db)).find(row => row.entry.id === id).entry;
  const id = "nist-pqc-signatures";
  const initial = await active(id);
  assert.equal(initial.revision, 2);
  await publish(db, { ...initial, revision: 3, action: "Workspace-specific review guidance." });
  await initializeSignal(db);
  assert.equal((await active(id)).action, "Workspace-specific review guidance.");
  const { rows } = await db.query("SELECT revision FROM signal_catalog WHERE id=$1 ORDER BY revision", [id]);
  assert.deepEqual(rows.map(row => row.revision), [1, 2, 3]);
});

test("publish, correct, review and withdraw against a stored snapshot", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "buoy-signal-")),
    db = await database();
  t.after(async () => {
    await db.close();
    rmSync(root, { recursive: true, force: true });
  });
  const signal = await localSignal(db, root),
    dispatch = api(db, { signal });
  const a = await createWorkspace(db, "owner"),
    b = await createWorkspace(db, "other");
  const editor = readFileSync(join(root, "signal-editor.key"), "utf8");
  const request = (path, key, body) =>
    dispatch(
      new Request("http://localhost" + path, {
        method: body ? "POST" : "GET",
        headers: key ? { authorization: "Bearer " + key } : {},
        body: body ? JSON.stringify(body) : undefined,
      }),
    );
  const write = (rev, inv) =>
    request("/v1/scans", a.keys.write, {
      repository: "etag",
      revision: rev,
      inventory: inv,
    });
  const entry = {
    ...catalog[0],
    id: "fixture-guidance",
    status: "published",
    ruleVersion: 1,
  };
  const events = async (key) =>
    (await (await request("/v1/signal/events", key)).json()).filter(
      (r) => r.details.advisory.id === entry.id,
    );
  const send = (e, key = editor) => request("/v1/signal/catalog", key, e);
  assert.equal((await write("one", fixture)).status, 201);
  assert.equal((await send(entry, a.keys.admin)).status, 403);
  assert.equal((await send(entry)).status, 200);
  assert.equal((await send(entry)).status, 200);
  let [first] = await events(a.keys.read);
  assert.equal(first.details.locations[0].line, 46);
  const ack = (id) => "/v1/signal/events/" + id + "/acknowledge";
  assert.equal((await request(ack(first.id), b.keys.admin, {})).status, 404);
  assert.equal((await request(ack(first.id), a.keys.read, {})).status, 403);
  assert.equal((await request(ack(first.id), a.keys.admin, {})).status, 200);
  assert.equal((await request("/v1/signal/events")).status, 401);
  assert.deepEqual(await events(b.keys.read), []);
  const review = "/v1/signal/events/" + first.id + "/review";
  const decision = {
    status: "investigating",
    reason: "Confirm cache semantics with the owner.",
  };
  assert.equal((await request(review, b.keys.admin, decision)).status, 404);
  assert.equal(
    (await request(review, a.keys.admin, { ...decision, reason: "" })).status,
    422,
  );
  assert.equal((await request(review, a.keys.admin, decision)).status, 200);
  assert.equal((await request(review, a.keys.admin, decision)).status, 200);
  assert.equal(
    (await request(review, a.keys.admin, { ...decision, status: "dismissed" }))
      .status,
    409,
  );
  const correction = {
    ...entry,
    revision: 2,
    action: "Trace the validator consumer.",
  };
  assert.equal((await send(correction)).status, 200);
  assert.equal((await send({ ...correction, revision: 4 })).status, 409);
  assert.equal(
    (await send({ ...correction, revision: 3, status: "withdrawn" })).status,
    200,
  );
  let rows = await events(a.keys.read);
  assert.deepEqual(
    rows.map((r) => r.details.kind),
    ["withdrawn", "updated", "matched"],
  );
  assert.ok(rows.every((r) => r.report === first.report));
  assert.ok(rows[2].acknowledged_at);
  const scan = structuredClone(fixture);
  scan.findings[0].line += 2;
  assert.equal((await write("two", scan)).status, 201);
  assert.equal((await events(a.keys.read)).length, 3);
  assert.equal((await send({ ...correction, revision: 4 })).status, 200);
  assert.equal((await write("three", fixture)).status, 201);
  assert.equal((await events(a.keys.read)).length, 4);
  scan.coverage.skipped = ["unreadable"];
  assert.equal((await write("partial", scan)).status, 422);
  for (const path of [
    "/signal",
    "/advisories",
    "/advisories.json",
    "/advisories/rss.xml",
    "/advisories/" + entry.id,
  ])
    assert.equal((await request(path)).status, 200, path);
  assert.equal((await request("/advisories/missing")).status, 404);
});
test("readiness distinguishes operations and preserves unknowns and coverage", () => {
  const f = (algorithm, purpose) => ({ algorithm, purpose });
  const findings = [
    f("ed25519", "signature"),
    f("ecdh", "deriveKey"),
    f("rsa-oaep", "encrypt"),
    ...configuration("nginx.conf", "ssl_ecdh_curve X25519MLKEM768:X25519;"),
    f("sha256", "digest"),
    f("ec", "key generation"),
    ...analyze(
      "keys.js",
      'import {generateKeyPairSync} from "node:crypto"; generateKeyPairSync("ml-kem-768");',
    ),
  ];
  const result = readiness({ ...fixture, findings });
  assert.equal(Object.keys(result.groups).length, 7);
  assert.deepEqual(result.coverage, fixture.coverage);
});
