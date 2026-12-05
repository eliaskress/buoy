import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync,mkdtempSync,rmSync,statSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {exportAssessment} from "../src/assessment.mjs";
import {migrationBacklog} from "../src/migration.mjs";
test("private assessment preserves snapshot and safe markup with a separate CBOM",t=>{
 const tmp=mkdtempSync(join(tmpdir(),"buoy-assess-"));t.after(()=>rmSync(tmp,{recursive:true,force:true}));
 const out=join(tmp,"review"),raw=readFileSync(new URL("../examples/etag/inventory.json",import.meta.url),"utf8");
 const report=exportAssessment(raw,out,{revision:"<script>bad</script>"});
 assert.equal(report.guidance.length,1);assert.equal(statSync(out).mode&0o777,0o700);
 assert.match(readFileSync(join(out,"index.html"),"utf8"),/&lt;script&gt;/);
 assert.equal(JSON.parse(readFileSync(join(out,"cbom.json"))).specVersion,"1.6");
 assert.throws(()=>exportAssessment(raw,out));
});
test("migration options preserve signature and agreement prerequisites",()=>{
 const f=(file,algorithm,purpose)=>({id:file,file,line:1,algorithm,purpose});
 const items=migrationBacklog({coverage:{},findings:[f("sig.ts","ed25519","signature"),f("peer.go","ecdh","deriveKey")]});
 assert.equal(items[0].candidate,"ML-DSA");assert.equal(items[0].runtimeOptions[0].language,"js");
 assert.equal(items[1].candidate,"ML-KEM");assert.equal(items[1].runtimeOptions[0].language,"go");
});
