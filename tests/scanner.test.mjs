import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync, symlinkSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { analyze } from "../src/analyze.mjs";
import { scan, diff } from "../src/inventory.mjs";

test("scoped imports and requires identify real call sites, excluding shadowed names and comments", () => {
  const source = `import { createHash as h } from 'node:crypto';
    import * as c from 'crypto';
    const { createHmac: sign } = require('node:crypto');
    h('sha256'); c.createSign('RSA-SHA256'); sign('sha512', 'private');
    function shadow(h) { h('sha1') }
    // h('md5')
    console.log("c.createHash('md5')");`;
  assert.deepEqual(
    analyze("sample.ts", source).map((f) => f.algorithm),
    ["sha256", "rsa-sha256", "sha512"],
  );
});
test("unrecognized and dynamic arguments do not leak into evidence", () => {
  const results = analyze(
    "sample.js",
    "import c from 'crypto'; c.createHash(secret); c.createCipheriv('private', key, iv)",
  );
  assert.equal(results.length, 2);
  assert.ok(results.every((f) => f.algorithm === null));
  assert.ok(!JSON.stringify(results).includes("private"));
});
test("baseline tolerates line shifts and reports added and removed observations", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "buoy-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, "index.js");
  const source = "import c from 'crypto'; c.createHash('sha256');";
  writeFileSync(path, source);
  symlinkSync(path, join(dir, "link.js"));
  const baseline = scan(dir);
  writeFileSync(path, "\n" + source);
  assert.deepEqual(diff(baseline, scan(dir)), { added: [], removed: [] });
  writeFileSync(path, source.replace("sha256", "sha512"));
  const changes = diff(baseline, scan(dir));
  assert.equal(changes.added[0].algorithm, "sha512");
  assert.equal(changes.removed[0].algorithm, "sha256");
  writeFileSync(path, "import {");
  assert.throws(() => diff(baseline, scan(dir)), /skipped/);
});
test("Python parser distinguishes hashlib and hmac calls from prose and unrelated methods", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "buoy-python-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(
    join(dir, "example.py"),
    [
      "import hashlib as h",
      "from hmac import new as mac",
      "h.sha256(data)",
      'mac(key, data, digestmod="sha512")',
      "# h.md5()",
      "user.sha256()",
      "h.new(choice)",
    ].join("\n"),
  );
  assert.deepEqual(
    scan(dir).findings.map((f) => f.algorithm),
    ["sha256", "sha512", null],
  );
});
test("Go import aliases, raw strings, unrelated selectors and shadowing", async () => {
  const { analyzeGo } = await import("../src/go.mjs");
  const source =
    'package app\nimport ( h "crypto/sha256"; "crypto/aes" )\nfunc f(){ h.Sum256(data); aes.NewCipher(key); other.Sum256(data); println(`h.Sum256(data)`) }';
  assert.deepEqual(
    analyzeGo("a.go", source).map((f) => f.algorithm),
    ["sha256", "aes"],
  );
  assert.deepEqual(
    analyzeGo("a.go", source + "\nfunc g(h other){ h.Sum256(nil) }").map(
      (f) => f.algorithm,
    ),
    ["aes"],
  );
});
test("exports check cryptographic assets against the bundled CycloneDX constraints", async () => {
  const { cbom, assess } = await import("../src/exports.mjs");
  const { validateCbom } = await import("../src/validate-cbom.mjs");
  const findings = analyze(
    "a.ts",
    "import c from 'crypto'; c.createHash('sha1'); c.createHash(choice)",
  );
  const bom = cbom({ findings });
  assert.equal(validateCbom(bom).components.length, 2);
  assert.equal(assess({ findings })[0].policy.status, "manual review");
  bom.components[0].type = "made-up";
  assert.throws(() => validateCbom(bom), /validation failed/);
});
test("requirements and package metadata are capabilities only", async () => {
  const { dependencies } = await import("../src/manifests.mjs");
  assert.deepEqual(
    dependencies("requirements.txt", "PyJWT==1.0\n# cryptography\n").map(
      (f) => f.library,
    ),
    ["pyjwt"],
  );
  const f = dependencies(
    "package.json",
    '{"dependencies":{"jose":"*","other":"*"}}',
  )[0];
  assert.equal(f.algorithm, null);
  assert.equal(f.evidence, "dependency declared");
});
test("nested ignore rules and explicit project exclusions", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "buoy-ignore-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, ".gitignore"), "private.js\n");
  writeFileSync(join(dir, ".buoyignore"), "other.js\n");
  for (const name of ["private.js", "other.js", "kept.js"])
    writeFileSync(
      join(dir, name),
      "import c from 'crypto';c.createHash('sha1')",
    );
  assert.deepEqual(
    scan(dir).findings.map((f) => f.file),
    ["kept.js"],
  );
});
test("Web Crypto, JOSE, forge, CryptoJS and JWT call evidence", () => {
  const code = `import jwt from 'jsonwebtoken'; import * as jose from 'jose';
 import forge from 'node-forge'; import CryptoJS from 'crypto-js';
 const algo='SHA-256'; crypto.subtle.digest(algo, data);
 jwt.sign(payload,key,{algorithm:'RS256'}); jose.generateKeyPair('ES256');
 forge.md.sha256.create();CryptoJS.SHA512(data);
 function misleading(crypto){crypto.subtle.digest('SHA-1',data)}`;
  assert.deepEqual(
    analyze("a.ts", code).map((f) => f.algorithm),
    ["sha-256", "rs256", "es256", "sha256", "sha512"],
  );
});
test("config records explicit protocols and omits private PEM material and disabled flags", async () => {
  const { configuration } = await import("../src/configuration.mjs");
  const result = configuration(
    "ssl.conf",
    "ssl_protocols TLSv1.2 TLSv1.3;\nSSLProtocol -TLSv1 +TLSv1.2\n# ssl_protocols TLSv1;",
  );
  assert.deepEqual(
    result.map((f) => f.algorithm),
    ["TLSv1.2", "TLSv1.3", "TLSv1.2"],
  );
  assert.deepEqual(
    configuration(
      "server.pem",
      "-----BEGIN PRIVATE KEY-----\nprivate\n-----END PRIVATE KEY-----",
    ),
    [],
  );
});
test("Python cryptography objects, JWT parameters and TLS contexts are differentiated", (t) => {
  const root = mkdtempSync(join(tmpdir(), "buoy-libs-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  writeFileSync(
    join(root, "app.py"),
    [
      "from cryptography.hazmat.primitives import hashes",
      "from Crypto.Cipher import AES",
      "import jwt",
      "import ssl",
      "hashes.SHA384()",
      "AES.new(key,mode)",
      'jwt.encode(data,key,algorithm="RS256")',
      "ssl.create_default_context()",
    ].join("\n"),
  );
  assert.deepEqual(
    scan(root).findings.map((f) => f.algorithm),
    ["sha384", "aes", "rs256", null],
  );
});
test("offline browser parser and CLI agree on findings and fingerprints", async (t) => {
  const { browserBundle, pythonAsset, pythonAssetNames } = await import("../src/browser-build.mjs");
  const { runInNewContext } = await import("node:vm");
  const { Worker } = await import("node:worker_threads");
  const root = mkdtempSync(join(tmpdir(), "buoy-browser-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const assets = mkdtempSync(join(tmpdir(), "buoy-browser-python-"));
  t.after(() => rmSync(assets, { recursive: true, force: true }));
  for (const name of pythonAssetNames) writeFileSync(join(assets, name), pythonAsset(name));
  const workerPath = join(assets, "worker-bridge.mjs");
  writeFileSync(workerPath, `
import { parentPort } from "node:worker_threads";
globalThis.postMessage = value => parentPort.postMessage(value);
await import("./python-worker.mjs");
parentPort.on("message", data => globalThis.onmessage({ data }));
`);
  class TestWorker {
    constructor(url) {
      assert.equal(url.href, "https://fixture.invalid/buoy-python/python-worker.mjs");
      this.worker = new Worker(workerPath);
      this.worker.on("message", data => this.onmessage?.({ data }));
      this.worker.on("error", error => this.onerror?.(error));
      t.after(() => this.worker.terminate());
    }
    postMessage(data) { this.worker.postMessage(data); }
    terminate() { return this.worker.terminate(); }
  }
  const box = {
    TextEncoder, TextDecoder, atob, performance, crypto: globalThis.crypto,
    Worker: TestWorker, URL, setTimeout, clearTimeout,
    document: { currentScript: { src: "https://fixture.invalid/buoy-browser.js" } },
  };
  box.window = box;
  runInNewContext(browserBundle(), box, { contextCodeGeneration: { strings: false, wasm: true } });
  const source =
    "import c from 'crypto'; c.createHash('sha256'); c.createHash(userInput);";
  writeFileSync(join(root, "index.js"), source);
  const reactNative = "import * as Expo from 'expo-crypto'; Expo.digest(Expo.CryptoDigestAlgorithm.SHA256, bytes);";
  writeFileSync(join(root, "App.tsx"), reactNative);
  const go = 'package sample\nimport "crypto/rand"\nfunc sample() { rand.Read(data) }';
  writeFileSync(join(root, "digest.go"), go);
  const sources = {
    "Digest.java": 'import java.security.MessageDigest; class Digest { void run() { MessageDigest.getInstance("SHA-256"); } }',
    "Digest.kt": 'import java.security.MessageDigest as Hash\nfun run() { Hash.getInstance("SHA-256") }',
    "Digest.swift": "import CryptoKit\nlet digest = SHA256.hash(data: bytes)",
    "digest.py": "import hashlib\nhashlib.sha256(bytes)",
    "broken.py": "def invalid(:",
  };
  for (const [name, contents] of Object.entries(sources)) writeFileSync(join(root, name), contents);
  const result = await box.scanBuoyFiles([
    new File([source], "index.js"),
    new File([reactNative], "App.tsx"),
    new File([go], "digest.go"),
    ...Object.entries(sources).map(([name, contents]) => new File([contents], name)),
  ]);
  assert.deepEqual(JSON.parse(JSON.stringify(result)), scan(root));
});
test("lockfiles report dependency evidence independently of source usage", async () => {
  const { dependencies } = await import("../src/manifests.mjs");
  const cases = [
    [
      "package-lock.json",
      '{"packages":{"node_modules/jose":{"version":"6"}}}',
      "jose",
    ],
    ["pnpm-lock.yaml", "packages:\n  jose@6.0.0:\n    resolution: {}", "jose"],
    ["yarn.lock", 'jsonwebtoken@^9:\n  version "9.0"', "jsonwebtoken"],
    ["Pipfile.lock", '{"default":{"pyjwt":{"version":"==2"}}}', "pyjwt"],
    ["uv.lock", '[[package]]\nname = "pyjwt"\n', "pyjwt"],
    ["poetry.lock", '[[package]]\nname = "cryptography"\n', "cryptography"],
    ["go.sum", "golang.org/x/crypto v0.1.0 h1:fixture", "golang.org/x/crypto"],
  ];
  for (const [name, text, lib] of cases) {
    const rows = dependencies(name, text);
    assert.deepEqual(
      rows.map((r) => r.library),
      [lib],
    );
    assert.equal(rows[0].algorithm, null);
    assert.equal(rows[0].evidence, "dependency in lockfile");
  }
});
test("CLI output, configured policy failure and rescoring", async (t) => {
  const { spawnSync } = await import("node:child_process");
  const root = mkdtempSync(join(tmpdir(), "buoy-policy-"));
  t.after(() => rmSync(root, { force: true, recursive: true }));
  writeFileSync(join(root, "ssl.conf"), "ssl_protocols TLSv1 TLSv1.3;");
  const path = join(root, "inventory.json");
  const cli = new URL("../src/cli.mjs", import.meta.url).pathname;
  const result = spawnSync(process.execPath, [
    cli,
    "scan",
    root,
    "--format",
    "json",
    "--output",
    path,
    "--policy",
    "minimum-tls-version",
    "--fail-on",
    "policy-violation",
  ]);
  assert.equal(result.status, 1);
  const rescored = spawnSync(process.execPath, [cli, "rescore", path], {
    encoding: "utf8",
  });
  assert.equal(rescored.status, 0);
  assert.equal(JSON.parse(rescored.stdout)[0].algorithm, "TLSv1");
});

test("API-key operations retain bound call sites without guessing an algorithm", () => {
  const code = `import {createHmac,randomBytes,timingSafeEqual as equal} from "node:crypto";
 const id=randomBytes(9); const secret=randomBytes(32);
 createHmac("sha256",secret); equal(left,right);
 function shadow(randomBytes){randomBytes(1)} other.timingSafeEqual(a,b);`;
  const rows = analyze("src/lib/auth/api-keys.ts", code);
  assert.deepEqual(
    rows.map((f) => f.method),
    ["randomBytes", "randomBytes", "createHmac", "timingSafeEqual"],
  );
  assert.ok(
    rows
      .filter((f) => f.method !== "createHmac")
      .every((f) => f.algorithm === null && f.evidence === "explicit API call"),
  );
});
test("historical records are grouped once, including overlapping paths", async () => {
  const { default: groups } = await import("../web/groups.cjs");
  const files = [
    "src/auth.ts",
    "scripts/verify.ts",
    "src/auth.test.ts",
    "output/test/x.ts",
    "pnpm-lock.yaml",
    "config/server.conf",
    "unknown.js",
  ];
  const counts = groups.inventoryCounts(
    files.map((file, i) => ({
      file,
      purpose: i === 4 ? "dependency" : "digest",
      evidence: i === 5 ? "configuration declaration" : "explicit static usage",
    })),
  );
  assert.deepEqual(Object.values(counts), [1, 2, 1, 1, 1, 1]);
});

test("explained coverage groups omissions without enumerating ignored directories", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "buoy-coverage-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(join(dir, "vendor"));
  writeFileSync(join(dir, "vendor", "inside.rb"), "");
  writeFileSync(join(dir, ".buoyignore"), "ignored.js");
  for (const name of ["ignored.js", "site.min.js", "one.RB", "two.rb", "README"])
    writeFileSync(join(dir, name), "");
  const { coverage } = scan(dir, { explainCoverage: true });
  assert.equal(coverage.excluded, 4);
  assert.equal(coverage.unsupported, 3);
  assert.deepEqual(JSON.parse(JSON.stringify(coverage.breakdown)), {
    unsupported: { "no adapter": { ".rb": 2, "(no extension)": 1 } },
    excluded: {
      "hidden path": { "(no extension)": 1 }, ".buoyignore": { ".js": 1 },
      "generated filename": { ".js": 1 }, "built-in exclusion": { directory: 1 },
    },
  });
  assert.equal(scan(dir).coverage.breakdown, undefined);
});
