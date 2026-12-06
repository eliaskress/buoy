import {createHash} from "node:crypto";
import {readdirSync,readFileSync,existsSync,mkdirSync,writeFileSync,rmSync} from "node:fs";
import {join} from "node:path";
import {spawnSync} from "node:child_process";
import {fileURLToPath} from "node:url";
import {assess,cbom} from "./exports.mjs";
import {matchAdvisories} from "./advisories.mjs";
import {readiness} from "./readiness.mjs";
import {migrationBacklog} from "./migration.mjs";

export function exportAssessment(raw,out,{revision=null,snapshotDate=null,pdf=false,reviews=null}={}){
  const inventory=JSON.parse(raw);
  if(snapshotDate && !/^\d{4}-\d{2}-\d{2}$/.test(snapshotDate)) throw Error("Use YYYY-MM-DD for the snapshot date.");
  const report={schemaVersion:1,revision,snapshotDate,snapshotSha256:createHash("sha256").update(raw).digest("hex"),
    readiness:readiness(inventory),guidance:matchAdvisories(inventory),policies:assess(inventory),migration:migrationBacklog(inventory),
    reviewScope:"Local inventory export. Workspace decisions and exceptions require separate review."};
  const ids=new Set(inventory.findings.map(f=>f.id));
  report.decisions=reviews?readdirSync(reviews).filter(n=>/^[a-f0-9-]{36}\.json$/.test(n)).map(n=>JSON.parse(readFileSync(join(reviews,n),"utf8"))).filter(e=>ids.has(e.finding) && e.snapshotSha256===report.snapshotSha256).sort((a,b)=>a.at.localeCompare(b.at)||a.id.localeCompare(b.id)):[];
  for(const e of report.decisions){
    const item=report.migration.find(m=>m.finding===e.finding);
    if(item){item.owner=e.owner;item.status=e.status;}
  }
  report.reviewScope=reviews?"Includes supplied local decisions tied to this exact inventory.":"Local inventory export. No decision journal supplied.";
  if(existsSync(out))throw Error("Choose a new directory for the private report.");
  mkdirSync(out,{mode:0o700});
  const write=(name,body)=>writeFileSync(join(out,name),body,{mode:0o600,flag:"wx"});
  try {
    write("assessment.json",JSON.stringify(report,null,2));
    write("cbom.json",JSON.stringify(cbom(inventory),null,2));
    const esc=s=>String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
    const lines=["Revision · "+(revision??"unspecified"),"Snapshot date · "+(snapshotDate??"unspecified"),"SHA-256 · "+report.snapshotSha256,report.reviewScope,
      "Coverage · "+inventory.coverage.analyzed+" analyzed, "+inventory.coverage.unsupported+" unsupported, "+inventory.coverage.excluded+" excluded, "+inventory.coverage.skipped.length+" skipped.",
      "Advisories · "+report.guidance.length,...report.guidance.flatMap(a=>[a.title,a.confidence,a.action,a.source,...a.locations.map(l=>l.file+":"+l.line+" · "+l.method)]),
      "Migration candidates · "+report.migration.length,...report.migration.flatMap(m=>[m.file+":"+m.line+" · "+m.group,m.milestone,...m.runtimeOptions.map(r=>r.name+" · "+r.version)]),
      "Policy observations · "+report.policies.length,...report.policies.map(p=>p.file+":"+p.line+" · "+p.policy.id+" "+p.policy.version),...report.decisions.map(d=>d.finding+" · "+d.owner+" · "+d.status+" · "+d.reason),report.readiness.interpretation];
    write("index.html",`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Buoy inventory assessment</title><style>body{font:16px/1.5 system-ui;max-width:50rem;margin:3rem auto;padding:0 1rem;color:#16334a}p{overflow-wrap:anywhere}@media print{nav{display:none}}</style><main><h1>Cryptographic inventory assessment</h1>${lines.map(s=>"<p>"+esc(s)+"</p>").join("")}<nav><a href="assessment.json">Assessment JSON</a> · <a href="cbom.json">CycloneDX inventory</a></nav></main></html>`);
    if(pdf) {
      const run=spawnSync("python3",[fileURLToPath(new URL("./assessment_pdf.py",import.meta.url)),join(out,"assessment.pdf")],{input:JSON.stringify(lines),encoding:"utf8",timeout:90000});
      if(run.status!==0) throw Error("PDF export needs Python 3 and ReportLab. Run without --pdf for HTML and JSON.");
    }
  }catch(e){rmSync(out,{recursive:true,force:true});throw e;}
  return report;
}
