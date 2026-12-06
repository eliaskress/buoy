import {readFileSync} from "node:fs";
import {performance} from "node:perf_hooks";
import {createWorkspace,database} from "../src/store.mjs";
import {migrate} from "../hosted/db.mjs";
import {enroll,ingest} from "../hosted/monitor.mjs";
import {reviewSignal} from "../hosted/advisories.mjs";
import {catalog} from "../src/advisories.mjs";
const inventory=JSON.parse(readFileSync(new URL("../examples/etag/inventory.json",import.meta.url)));
const results=[];
for(const count of [1,10,30]){
 const db=await database();
 try{
  await migrate(db);
  const org=await createWorkspace(db,"benchmark");
  for(let i=0;i<count;i++){
    const repository="benchmark/repo-"+i;
    const {id,key}=await enroll(db,org.id,repository,"internal@example.invalid",count);
    await ingest(db,key,{repository,attempt:1,run:1,revision:"a".repeat(40),version:"0.1.1",status:"success",inventory},async()=>true);
    await db.query("INSERT INTO monitor_advisory_settings(monitor) VALUES($1)",[id]);
  }
  const start=performance.now();let batches=0,processed=0,n;
  while((n=await reviewSignal(db,catalog))>0){processed+=n;batches++;}
  const elapsedMs=Math.round(performance.now()-start);
  const {rows:[record]}=await db.query("SELECT count(*)::int AS queued,sum(octet_length(body))::int AS body_bytes FROM monitor_mail WHERE event LIKE 'advisory/signal/%'");
  results.push({repositories:count,processed,batches,elapsedMs,...record});
 }finally{await db.close();}
}
console.log(JSON.stringify({scope:"Local PGlite, one material advisory per repository, five reviewed rules, public etag inventory. Provider delivery excluded.",results},null,2));
