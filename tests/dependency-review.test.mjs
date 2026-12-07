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
test("CycloneDX resolves Go and PyPI versions and reports unresolved provenance", () => {
  const rows = dependencyReview({ bomFormat: "CycloneDX", components: [
    { purl: "pkg:golang/golang.org/x/crypto@v0.30.0", "bom-ref": "affected-go" },
    { purl: "pkg:golang/golang.org/x/crypto@v0.31.0", "bom-ref": "fixed-go" },
    { purl: "pkg:pypi/Cryptography@46.0.6", "bom-ref": "affected-py" },
    { purl: "pkg:pypi/cryptography@46.0.7", "bom-ref": "fixed-py" },
    { purl: "pkg:pypi/cryptography@46.0.7rc1", "bom-ref": "prerelease" },
    { purl: "pkg:pypi/cryptography@46.0.6?repository_url=https://example.invalid", "bom-ref": "fork" },
    { purl: "pkg:pypi/cryptography@46.0.7", version: "46.0.6", "bom-ref": "conflict" },
  ] }).evidence;
  assert.deepEqual(Object.fromEntries(rows.map(row => [row.path, row.status])), {
    "affected-go": "affected version", "fixed-go": "outside reviewed range",
    "affected-py": "affected version", "fixed-py": "outside reviewed range",
    prerelease: "needs verification", fork: "needs verification", conflict: "needs verification",
  });
});

test("Maven and Swift exact versions work with a supplied snapshot", () => {
  const feed = {
    retrieved: "2026-12-07",
    advisories: [{
      id: "fixture-mobile",
      modified: "2026-12-07",
      affected: [
        { package: { ecosystem: "Maven", name: "org.example:crypto" }, versions: ["1.2"] },
        { package: { ecosystem: "Swift", name: "github.com/example/swift-crypto" }, versions: ["1.0.0"] },
      ],
    }],
  };
  const result = dependencyReview({ bomFormat: "CycloneDX", components: [
    { purl: "pkg:maven/org.example/crypto@1.2" },
    { purl: "pkg:swift/github.com/example/swift-crypto@1.0.0" },
  ] }, {}, feed);
  assert.deepEqual(result.evidence.map(row => [row.ecosystem, row.status]), [
    ["Maven", "affected version"], ["Swift", "affected version"],
  ]);
});
