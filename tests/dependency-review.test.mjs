import test from "node:test";
import assert from "node:assert/strict";
import {dependencyReview} from "../src/dependency-review.mjs";
test("cached npm rule distinguishes boundaries, unknown sources and declared-only evidence",()=>{
  const assess=(version,resolved="https://registry.npmjs.org/node-forge/-/node-forge.tgz")=>dependencyReview({lockfileVersion:3,packages:{"":{dependencies:{"node-forge":"^1"}},"node_modules/node-forge":{version,resolved}}}).evidence[0];
  assert.equal(assess("1.2.9").status,"affected version");
  assert.equal(assess("1.3.0").status,"outside reviewed range");
  assert.equal(assess("1.3.0-rc.1").status,"affected version");
  assert.equal(assess("1.2.9","file:vendor").status,"needs verification");
  assert.equal(dependencyReview({lockfileVersion:2,packages:{"":{dependencies:{"node-forge":"*"}}}}).evidence[0].version,null);
});
test("a newer withdrawal suppresses its alias; old snapshots report freshness",()=>{
  const record={id:"GHSA-fixture",aliases:["CVE-fixture"],modified:"2026-01-01",affected:[{package:{name:"node-forge",ecosystem:"npm"},ranges:[{type:"SEMVER",events:[{introduced:"0"},{fixed:"1.3.0"}]}]}]};
  const feed={retrieved:"2026-01-01",advisories:[record,{...record,id:"CVE-fixture",aliases:["GHSA-fixture"],modified:"2026-02-01",withdrawn:"2026-02-01"}]};
  const result=dependencyReview({lockfileVersion:3,packages:{"":{dependencies:{"node-forge":"*"}}}},{},feed,Date.parse("2026-12-04"));
  assert.equal(result.cacheOlderThanSevenDays,true);assert.deepEqual(result.evidence,[]);
});
