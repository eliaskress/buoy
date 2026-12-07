import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { execFileSync, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { compareKeys, inventoryChanges } from "../src/pr-check.mjs";

test("PR inventory compares mobile, Python and Go source and withholds removals on parse failure", t => {
  const dir = mkdtempSync(join(tmpdir(), "buoy-native-pr-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const git = (...args) => execFileSync("git", args, { cwd: dir, encoding: "utf8" }).trim();
  git("init", "-q");
  function commit() {
    git("add", "-A");
    git("-c", "user.name=Test", "-c", "user.email=test@example.org", "-c", "commit.gpgsign=false", "commit", "-qm", "fixture");
    return git("rev-parse", "HEAD");
  }
  const write = (name, source) => writeFileSync(join(dir, name), source);
  write("Crypto.swift", "import CryptoKit\nlet digest = Insecure.MD5.hash(data: bytes)\n");
  const base = commit();
  write("Crypto.swift", "import CryptoKit\nlet digest = SHA256.hash(data: bytes)\n");
  write("Crypto.kt", 'import javax.crypto.Cipher as NativeCipher\nfun scan() { NativeCipher.getInstance("AES/GCM/NoPadding") }\n');
  write("Crypto.java", 'import javax.crypto.Mac; class Crypto { void scan() throws Exception { Mac.getInstance("HmacSHA256"); } }');
  write("digest.go", 'package sample\nimport "crypto/sha256"\nfunc digest(p []byte) { sha256.Sum256(p) }');
  write("digest.py", 'import hashlib\nhashlib.sha256(data)');
  const head = commit();
  const report = inventoryChanges(base, head, dir);
  assert.deepEqual(report.skipped, []);
  assert.deepEqual(report.added.map(({ file, algorithm }) => [file, algorithm]), [
    ["Crypto.java", "hmacsha256"],
    ["Crypto.kt", "aes-gcm"],
    ["Crypto.swift", "sha-256"],
    ["digest.go", "sha256"],
    ["digest.py", "sha256"],
  ]);
  assert.deepEqual(report.removed.map(({ algorithm }) => algorithm), ["md5"]);
  assert.deepEqual(report.regressions, []);

  write("Broken.swift", "func {");
  write("broken.py", "def invalid(:");
  const partialHead = commit();
  const cli = fileURLToPath(new URL("../src/cli.mjs", import.meta.url));
  const result = spawnSync(process.execPath, [cli, "pr-inventory", base, partialHead, "--fail-on-additions"], {
    cwd: dir,
    encoding: "utf8",
  });
  assert.equal(result.status, 1, result.stderr);
  const partial = JSON.parse(result.stdout);
  assert.deepEqual(partial.added, report.added);
  assert.deepEqual(partial.skipped, ["Broken.swift", "broken.py"]);
  assert.deepEqual(partial.removed, []);

  write("Legacy.kt", 'import javax.crypto.Cipher\nfun scan() { Cipher.getInstance("AES/ECB/PKCS5Padding") }');
  write("legacy.go", 'package fixture\nimport "crypto/sha1"\nfunc scan(p []byte) { sha1.Sum(p) }');
  write("legacy.py", 'from Crypto.Cipher import AES\nAES.new(key, AES.MODE_ECB)');
  const regressionsHead = commit();
  const flagged = spawnSync(process.execPath, [cli, "pr-inventory", partialHead, regressionsHead, "--fail-on-regressions"], {
    cwd: dir,
    encoding: "utf8",
  });
  assert.equal(flagged.status, 1, flagged.stderr);
  assert.deepEqual(JSON.parse(flagged.stdout).regressions.map(({ file, rule }) => [file, rule]), [
    ["Legacy.kt", "ecb-mode"], ["legacy.go", "legacy-digest"], ["legacy.py", "ecb-mode"],
  ]);
  git("mv", "legacy.go", "moved.go");
  assert.deepEqual(inventoryChanges(regressionsHead, commit(), dir).regressions, []);
});

test("flags lost validation in git history, including a moved file", t => {
  const dir = mkdtempSync(join(tmpdir(),"buoy-pr-"));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const fn = guard => `export function decodeKey(key) {
    // The application expects a 32-byte encoded key.
    ${guard}
    return Buffer.from(key, "hex");
  }\n`;
  const strict = fn('if (!/^[0-9a-f]{64}$/i.test(key)) throw Error("invalid key");');
  const weak = fn('if (key.length !== 64) throw Error("invalid key");');
  assert.equal(compareKeys(strict,strict,"app.js").length,0);
  assert.equal(compareKeys(weak,strict,"app.js").length,0);
  assert.equal(compareKeys(strict,strict.replace(".test(key)",".test(other)"),"app.js").length,1);
  const git = (...args)=>execFileSync("git",args,{cwd:dir,encoding:"utf8"}).trim();
  git("init","-q");
  function commit() {
    git("add","-A");
    git("-c","user.name=Test","-c","user.email=test@example.org","-c","commit.gpgsign=false","commit","-qm","fixture");
    return git("rev-parse","HEAD");
  }
  writeFileSync(join(dir,"key.js"),strict);
  const base = commit();
  git("mv","key.js","loader.js");
  writeFileSync(join(dir,"loader.js"),weak);
  const head = commit();
  const cli = fileURLToPath(new URL("../src/cli.mjs",import.meta.url));
  const run = (a,b)=>spawnSync(process.execPath,[cli,"check-pr",a,b],{cwd:dir,encoding:"utf8",env:{...process.env,GITHUB_ACTIONS:"true"}});
  assert.equal(run(base,base).status,0);
  const result = run(base,head);
  assert.match(result.stdout,/::error file=loader.js,line=4/);
  assert.equal(result.status,1);
  writeFileSync(join(dir,"digest.js"),'import {createHash} from "node:crypto";createHash("sha1");');
  const introduced=commit();
  assert.equal(inventoryChanges(head,introduced,dir).added[0].algorithm,"sha1");
  writeFileSync(join(dir,"digest.js"),'import {createHash} from "node:crypto";createHash("sha256");');
  const changed=commit(), compared=inventoryChanges(introduced,changed,dir);
  assert.equal(compared.removed[0].algorithm,"sha1");assert.equal(compared.added[0].algorithm,"sha256");
  writeFileSync(join(dir,"other.js"),"const =");
  const partial=inventoryChanges(introduced,commit(),dir);
  assert.deepEqual(partial.removed,[]);assert.deepEqual(partial.skipped,["other.js"]);
});
