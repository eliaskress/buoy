import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { execFileSync, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { compareKeys, inventoryChanges } from "../src/pr-check.mjs";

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
