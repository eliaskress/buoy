import {readFileSync} from "node:fs";
import semver from "semver";

const snapshot=()=>JSON.parse(readFileSync(new URL("./dependency-feed.json",import.meta.url)));
function matchVersion(affected,version) {
  if(!semver.valid(version)) return "needs verification";
  if(affected.versions?.includes(version)) return "affected version";
  let unknown=false;
  for(const range of affected.ranges??[]) {
    if(range.type!=="SEMVER"){unknown=true;continue;}
    let start=null;
    for(const e of range.events) {
      if(e.introduced!==undefined){start=e.introduced;continue;}
      const end=e.fixed??e.last_affected??e.limit;
      if(start===null || !semver.valid(end) || (start!=="0" && !semver.valid(start))){unknown=true;continue;}
      if((start==="0" || semver.gte(version,start)) && (e.last_affected?semver.lte(version,end):semver.lt(version,end)))return "affected version";
      start=null;
    }
    if(start==="0" || (semver.valid(start) && semver.gte(version,start)))return "affected version";
  }
  return unknown || (!affected.ranges?.length && !affected.versions?.length)?"needs verification":"outside reviewed range";
}
export function dependencyReview(lock,manifest={},feed=snapshot(),now=Date.now()) {
  if (![2,3].includes(lock?.lockfileVersion) || !lock.packages || typeof lock.packages!=="object") throw Error("Expected npm package-lock version 2 or 3.");
  const root=lock.packages[""]??manifest;
  const declared=Object.assign({},root.dependencies,root.devDependencies,root.optionalDependencies,root.peerDependencies);
  const evidence=[],seen=new Set();
  for(const advisory of [...feed.advisories].sort((a,b)=>b.modified.localeCompare(a.modified))){
    const ids=[advisory.id,...(advisory.aliases??[])];
    if(ids.some(id=>seen.has(id)))continue;
    ids.forEach(id=>seen.add(id));
    if(advisory.withdrawn)continue;
    for(const affected of advisory.affected.filter(a=>a.package.ecosystem==="npm")){
      const name=affected.package.name;
      let observed=false;
      for(const [path,pkg] of Object.entries(lock.packages)){
        if(!path || !pkg || (pkg.name??path.split("node_modules/").pop())!==name)continue;
        const version=typeof pkg.version==="string"?pkg.version:null;
        const registry=typeof pkg.resolved==="string" && pkg.resolved.startsWith("https://registry.npmjs.org/"+name+"/-/");
        evidence.push({advisory:advisory.id,aliases:advisory.aliases??[],source:"https://osv.dev/vulnerability/"+advisory.id,name,version,declared:declared[name]??null,path,
          relationship:path==="node_modules/"+name && Object.hasOwn(declared,name)?"direct":"transitive or workspace",
          status:registry?matchVersion(affected,version):"needs verification"});
        observed=true;
      }
      if(!observed && Object.hasOwn(declared,name))evidence.push({advisory:advisory.id,name,relationship:"direct",version:null,declared:declared[name],path:"",status:"needs verification"});
    }
  }
  return {retrieved:feed.retrieved,cacheOlderThanSevenDays:now-Date.parse(feed.retrieved)>7*86400000,reviewedRecords:feed.advisories.length,evidence,
    scope:"Curated offline OSV snapshot for npm. Version evidence cannot establish runtime reachability. Unverified origins require review."};
}
