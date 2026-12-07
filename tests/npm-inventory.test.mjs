import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { diff, scan } from "../src/inventory.mjs";
import { normalize } from "../src/store.mjs";
import { matchAdvisories } from "../src/advisories.mjs";
import { cbom } from "../src/exports.mjs";
import { validateCbom } from "../src/validate-cbom.mjs";

test("finds installed runtime cryptography with stable operation IDs and npm provenance", t => {
  const root = mkdtempSync(join(tmpdir(), "buoy-inherited-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const pkg = "node_modules/middleware/node_modules/signer";
  const rootMeta = { name: "application", dependencies: { middleware: "1.0.0", signer: "2.0.0" }, devDependencies: { testkit: "1.0.0" } };
  const middleware = { name: "middleware", version: "1.0.0", dependencies: { signer: "*" } };
  const signer2 = { name: "signer", version: "2.0.0" };
  const testkit = { name: "testkit", version: "1.0.0" };
  const put = (path, value) => {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), typeof value === "string" ? value : JSON.stringify(value));
  };
  const inventory = (version, comparison) => {
    const signer = { name: "signer", version };
    put("package-lock.json", { lockfileVersion: 3, packages: {
      "": rootMeta, "node_modules/middleware": middleware, "node_modules/signer": signer2,
      [pkg]: signer, "node_modules/testkit": testkit,
    } });
    put(pkg + "/package.json", signer);
    put(pkg + "/index.js", 'import * as crypto from "node:crypto";\ncrypto.createHmac("sha256", key);\n' + comparison);
    return scan(root, { dependencyDepth: 4 });
  };
  put("package.json", rootMeta);
  put("node_modules/middleware/package.json", middleware);
  put("node_modules/signer/package.json", signer2);
  put("node_modules/testkit/package.json", testkit);
  const random = 'import { randomBytes } from "node:crypto"; randomBytes(16);';
  put("node_modules/signer/index.js", random);
  put("node_modules/testkit/index.js", random);

  const before = inventory("1.0.7", 'crypto.createHash("sha1");');
  assert.equal(scan(root).findings.length, 0);
  assert.deepEqual(before.coverage.skipped, []);
  assert.equal(before.coverage.dependencies.packages, 3);
  assert.equal(before.findings.length, 3);
  assert.deepEqual(before.findings.find(f => f.algorithm === "sha1").dependency, {
    name: "signer", version: "1.0.7", path: pkg, relationship: "transitive",
    source: "index.js", chain: [{ name: "middleware", version: "1.0.0" }, { name: "signer", version: "1.0.7" }],
  });
  assert.deepEqual(normalize(before), before);
  assert.equal(matchAdvisories(before).find(x => x.id === "nist-sha1-transition").locations[0].dependency.version, "1.0.7");
  const bom = validateCbom(cbom(before));
  assert.ok(bom.components.some(c => c.name === "signer" && c.version === "1.0.7"));
  assert.ok(bom.components.some(c => c.name === "signer" && c.version === "2.0.0"));

  const after = inventory("1.1.0", "crypto.timingSafeEqual(a, b);");
  const changes = diff(before, after);
  assert.deepEqual(changes.added.map(f => f.method), ["timingSafeEqual"]);
  assert.deepEqual(changes.removed.map(f => f.algorithm), ["sha1"]);
  assert.equal(changes.dependencyUpdates.length, 1);
  assert.equal(changes.dependencyUpdates[0].before.id, changes.dependencyUpdates[0].after.id);
  assert.equal(changes.dependencyUpdates[0].after.dependency.version, "1.1.0");
  const reordered = { ...before, findings: before.findings.map(f => ({
    ...f, dependency: Object.fromEntries(Object.entries(f.dependency).reverse()),
  })) };
  assert.deepEqual(diff(reordered, before).dependencyUpdates, []);
  assert.throws(() => diff(scan(root), after), /same dependency scan depth/);
  const shallow = scan(root, { dependencyDepth: 1 });
  assert.ok(shallow.coverage.skipped.some(x => x.reason.includes("depth limit")));
  assert.throws(() => normalize(shallow), /complete/);
  assert.throws(() => diff(after, shallow), /skipped source files/);
  assert.throws(() => diff(after, scan(root, { dependencyDepth: 5 })), /same dependency scan depth/);

  put(pkg + "/index.js", 'function {');
  const unparsed = scan(root, { dependencyDepth: 4 });
  assert.ok(unparsed.coverage.skipped.some(x => x.file === pkg + "/index.js" && x.reason === "syntax error"));
  assert.throws(() => normalize(unparsed), /complete/);
  assert.throws(() => diff(after, unparsed), /skipped source files/);

  rmSync(join(root, pkg), { recursive: true });
  const missing = scan(root, { dependencyDepth: 4 });
  assert.ok(missing.coverage.skipped.some(x => x.file === pkg && x.reason.includes("missing")));
  assert.throws(() => normalize(missing), /complete/);
  symlinkSync(join(root, "node_modules/signer"), join(root, pkg), "dir");
  assert.ok(scan(root, { dependencyDepth: 4 }).coverage.skipped.some(x => x.file === pkg && x.reason.includes("linked")));
  assert.throws(() => normalize({ ...after, findings: after.findings.map(f => ({
    ...f, dependency: { ...f.dependency, source: "../index.js" },
  })) }), /Invalid dependency provenance/);
});
