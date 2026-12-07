import {writeFileSync,renameSync,rmSync} from "node:fs";
import {randomUUID} from "node:crypto";
import {fileURLToPath} from "node:url";
// Curated public IDs only. No repository or package inventory enters the request.
const ids=["GHSA-cfm4-qjh2-4765","GHSA-x4jg-mjrx-434g","GO-2024-3321","PYSEC-2026-36"];
const advisories=[];
for(const id of ids){
  const r=await fetch("https://api.osv.dev/v1/vulns/"+id,{redirect:"error",signal:AbortSignal.timeout(15000)});
  if(!r.ok) throw Error("OSV unavailable; existing snapshot retained.");
  const data=await r.json();
  if(data.id!==id || !Array.isArray(data.affected) || !data.modified) throw Error("Invalid OSV record; existing snapshot retained.");
  advisories.push(Object.fromEntries(["id","aliases","modified","withdrawn","affected"].filter(k=>data[k]!==undefined).map(k=>[k,data[k]])));
}
const target=fileURLToPath(new URL("../src/dependency-feed.json",import.meta.url)),tmp=target+"."+randomUUID();
try{writeFileSync(tmp,JSON.stringify({retrieved:new Date().toISOString(),advisories},null,2)+"\n",{flag:"wx"});renameSync(tmp,target);}finally{rmSync(tmp,{force:true});}
