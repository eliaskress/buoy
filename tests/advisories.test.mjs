import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { analyze } from "../src/analyze.mjs";
import { catalog, matchAdvisories } from "../src/advisories.mjs";
import { migrate } from "../hosted/db.mjs";
import { reviewBaselines } from "../hosted/advisories.mjs";
import { enroll, ingest } from "../hosted/monitor.mjs";
import { database, createWorkspace } from "../src/store.mjs";
import { dispatch } from "../api/buoy.js";

const sample = JSON.parse(readFileSync(new URL("../examples/etag/inventory.json",import.meta.url)));
test("legacy CommonJS namespace calls require a stable, unescaped binding", () => {
  const setup = "var c = require('crypto');";
  const usage = "c.createHash('sha1');";
  assert.equal(analyze("sample.js",setup+usage)[0].algorithm,"sha1");
  assert.deepEqual(analyze("sample.js",setup+"function f(c){c.createHash('sha1')}"),[]);
  for (const mutation of ["c = other;", "receive(c);", "var c = other;"])
    assert.deepEqual(analyze("sample.js",setup+mutation+usage),[]);
});

test("guidance remains scoped to observed purposes and operations", () => {
  assert.equal(matchAdvisories(sample)[0].priority,"Investigate purpose");
  const run = (algorithm,purpose) => matchAdvisories({findings:[{algorithm,purpose}]});
  assert.equal(run("md5","authentication").length,0);
  assert.equal(run("TLSv1.1","configured TLS protocol")[0].id,"ietf-legacy-tls");
  assert.equal(run("ed25519","signature")[0].id,"nist-pqc-signatures");
  assert.equal(run(null,"dependency").length,0);
  assert.equal(run("ecdh","deriveKey")[0].id,"nist-pqc-establishment");
});

test("opted-in unchanged baselines receive each new advisory revision once", async t => {
  const db = await database();
  t.after(()=>db.close());
  await migrate(db);
  const org = await createWorkspace(db,"sandbox");
  const other = await createWorkspace(db,"other");
  await db.query("INSERT INTO monitoring_trials(workspace) VALUES($1),($2)",[org.id,other.id]);
  const {id,key} = await enroll(db,org.id,"example/etag","test@example.org",1);
  const preference = (token,advisoryAlerts) => dispatch(new Request("https://example.org/v1/monitor",{
    method:"POST",headers:{authorization:"Bearer "+token},body:JSON.stringify({ operation:"advisory-preference",id,advisoryAlerts })
  }),db,{BUOY_PUBLIC_ORIGIN:"https://example.org",BUOY_TRIALS_ENABLED:"1"});
  await ingest(db,key,{repository:"example/etag",attempt:1,run:1,revision:"a".repeat(40),version:"0.1.0",status:"success",inventory:sample},async()=>true);
  assert.equal(await reviewBaselines(db),0);
  assert.equal((await preference(other.keys.admin,true)).status,404);
  assert.equal((await preference(org.keys.admin,true)).status,200);
  assert.equal(await reviewBaselines(db,[]),1);
  assert.equal(await reviewBaselines(db),1);
  assert.equal(await reviewBaselines(db),0);
  const notices = async()=> (await db.query("SELECT body FROM monitor_mail WHERE event LIKE 'advisory/%'")).rows;
  assert.equal((await notices()).length,1);
  assert.match((await notices())[0].body,/index.js:46/);
  const updated = catalog.map(entry=>({...entry,revision:entry.revision+1}));
  await reviewBaselines(db,updated);
  await reviewBaselines(db,updated);
  assert.equal((await notices()).length,2);
  assert.equal((await preference(org.keys.admin,false)).status,200);
  assert.equal((await notices()).length,0);
  assert.equal(await reviewBaselines(db),0);
});
