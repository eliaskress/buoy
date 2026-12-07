import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { analyze } from "../src/analyze.mjs";
import { catalog, matchAdvisories } from "../src/advisories.mjs";
import { migrate } from "../hosted/db.mjs";
import { reviewBaselines } from "../hosted/advisories.mjs";
import { enroll, ingest } from "../hosted/monitor.mjs";
import { database, createWorkspace } from "../src/store.mjs";
import { dispatch } from "../api/buoy.js";
import { scan } from "../src/inventory.mjs";
import { exportAssessment } from "../src/assessment.mjs";
import { validateCbom } from "../src/validate-cbom.mjs";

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

test("equivalent signature evidence survives assessment, CBOM export and hosted monitoring", async t => {
  const root = mkdtempSync(join(tmpdir(), "buoy-parity-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const sources = {
    "android.java": 'import java.security.Signature; class Crypto { void scan() throws Exception { Signature.getInstance("SHA256withRSA"); } }',
    "android.kt": 'import java.security.Signature\nfun scan() { Signature.getInstance("SHA256withECDSA") }',
    "app.tsx": 'import { createSign } from "react-native-quick-crypto"; createSign("RSA-SHA256")',
    "ios.swift": 'import Security\nlet signature = SecKeyCreateSignature(key, .rsaSignatureMessagePKCS1v15SHA256, data, nil)',
    "server.go": 'package sample\nimport "crypto/rsa"\nfunc scan() { rsa.SignPSS(reader, key, hash, digest, nil) }',
    "server.js": 'import { createSign } from "node:crypto"; createSign("RSA-SHA256")',
    "server.py": 'import jwt\njwt.encode(data, key, algorithm="RS256")',
  };
  const baseline = scan(root);
  for (const [file, source] of Object.entries(sources)) writeFileSync(join(root, file), source);
  const inventory = scan(root);
  assert.deepEqual(inventory.coverage.skipped, []);
  const reportDir = join(root, "assessment");
  exportAssessment(JSON.stringify(inventory), reportDir);
  const assessment = JSON.parse(readFileSync(join(reportDir, "assessment.json"), "utf8"));
  const advisory = assessment.guidance.find(entry => entry.id === "nist-pqc-signatures");
  const files = Object.keys(sources);
  assert.deepEqual(advisory.locations.map(row => row.file), files);
  assert.equal(advisory.locations[0].algorithm, "sha256withrsa");
  assert.equal(advisory.locations[0].purpose, "signature configuration");
  assert.deepEqual(assessment.readiness.groups["classical signature"].map(row => row.file), files);
  assert.deepEqual(assessment.policies.map(row => row.file), files);
  assert.deepEqual(assessment.migration.find(row => row.file === "app.tsx").runtimeOptions, []);
  assert.ok(validateCbom(JSON.parse(readFileSync(join(reportDir, "cbom.json"), "utf8"))));
  const db = await database();
  t.after(() => db.close());
  await migrate(db);
  const org = await createWorkspace(db, "parity");
  const repository = "fixture/parity";
  const { id, key } = await enroll(db, org.id, repository, "test@example.invalid", 1);
  await db.query("INSERT INTO monitor_advisory_settings(monitor) VALUES($1)", [id]);
  const submit = (run, inventory) => ingest(db, key, {
    repository, run, revision: String(run).repeat(40), attempt: 1, version: "0.2.0", status: "success", inventory,
  }, async () => true);
  await submit(1, baseline);
  await reviewBaselines(db);
  await submit(2, inventory);
  await reviewBaselines(db);
  await reviewBaselines(db);
  const { rows } = await db.query("SELECT event,body FROM monitor_mail WHERE monitor=$1 ORDER BY event", [id]);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].event, "2/1");
  assert.match(rows[1].event, /^advisory\/nist-pqc-signatures\/2\//);
  for (const file of files) assert.ok(rows[1].body.includes(file + ":"));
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

test("hosted Signal rechecks an opted-in snapshot, scopes history, and queues material revisions", async t=>{
  const {reviewSignal}=await import("../hosted/advisories.mjs");
  const db=await database();t.after(()=>db.close());await migrate(db);
  const org=await createWorkspace(db,"pilot"), other=await createWorkspace(db,"control");
  await db.query("INSERT INTO monitoring_trials(workspace) VALUES($1),($2)",[org.id,other.id]);
  const {id,key}=await enroll(db,org.id,"pilot/etag","test@example.org",1);
  await ingest(db,key,{repository:"pilot/etag",attempt:1,run:1,revision:"a".repeat(40),version:"0.1.1",status:"success",inventory:sample},async()=>true);
  const env={BUOY_PUBLIC_ORIGIN:"https://example.org",BUOY_TRIALS_ENABLED:"1",BUOY_SIGNAL_ENABLED:"1"};
  const post=(who,body)=>dispatch(new Request("https://example.org/v1/monitor",{method:"POST",headers:{authorization:"Bearer "+who.keys.admin},body:JSON.stringify(body)}),db,env);
  assert.equal(await reviewSignal(db),0);
  await post(org,{operation:"advisory-preference",id,advisoryAlerts:true});
  await reviewBaselines(db);
  const rule=catalog[0];await reviewSignal(db);
  const queued=async()=>(await db.query("SELECT event FROM monitor_mail WHERE event LIKE 'advisory/signal/%'")).rows.length;
  assert.equal(await queued(),0);
  await reviewSignal(db,[{...rule,revision:2}]);assert.equal(await queued(),0);
  const update={...rule,revision:3,action:"Verify cache consumers."};
  await reviewSignal(db,[update]);assert.equal(await queued(),1);
  await reviewSignal(db,[{...update,revision:4,status:"withdrawn"}]);assert.equal(await queued(),2);
  const inbox=async who=>(await (await post(who,{operation:"signal-inbox"})).json());
  const rows=await inbox(org);assert.deepEqual(rows.map(e=>e.details.kind),["withdrawn","updated","matched"]);
  assert.deepEqual(await inbox(other),[]);
  const decision={operation:"signal-review",id:rows[0].id,status:"investigating",reason:"Confirm the withdrawal."};
  assert.equal((await post(other,decision)).status,404);
  assert.equal((await post(org,decision)).status,200);
  await post(org,{operation:"advisory-preference",id,advisoryAlerts:false});
  assert.equal(await queued(),0);
});

test("hosted digest groups identical recipients only within their workspace and retries with stable IDs",async t=>{
  const {reviewSignal}=await import("../hosted/advisories.mjs");
  const {deliverSignal}=await import("../hosted/signal-delivery.mjs");
  const db=await database();t.after(()=>db.close());await migrate(db);
  for(const [name,count] of [["pilot",2],["control",1]]){
    const org=await createWorkspace(db,name);
    for(let i=0;i<count;i++){
      const repository=name+"/repo"+i;
      const {id,key}=await enroll(db,org.id,repository,"pilot@example.invalid",10);
      await ingest(db,key,{repository,attempt:1,run:1,revision:"a".repeat(40),version:"0.1.1",status:"success",inventory:sample},async()=>true);
      await db.query("INSERT INTO monitor_advisory_settings(monitor) VALUES($1)",[id]);
    }
  }
  await reviewSignal(db);
  const attempts=[];let success=false;
  const send=async(url,req)=>{attempts.push([req.headers["idempotency-key"],JSON.parse(req.body).text]);return {ok:success};};
  const deliver=()=>deliverSignal(db,async()=>true,send,{RESEND_API_KEY:"fixture",BUOY_MAIL_FROM:"local@example.invalid"});
  assert.equal((await deliver()).failed,3);
  await db.exec("UPDATE monitor_mail SET retry_after=now()"); success=true;
  assert.equal((await deliver()).processed,3);assert.equal(attempts.length,4);
  assert.deepEqual(attempts.slice(0,2),attempts.slice(2));
  assert.ok(attempts.some(([,body])=>body.includes("pilot/repo0") && body.includes("pilot/repo1")));
  assert.ok(attempts.every(([,body])=>!(body.includes("pilot/repo") && body.includes("control/repo"))));
  assert.equal((await deliver()).processed,0);
});
