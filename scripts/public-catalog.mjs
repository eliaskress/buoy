import {mkdirSync,writeFileSync} from "node:fs";
import {join} from "node:path";
import {catalog} from "../src/advisories.mjs";
const escape=v=>String(v).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const root="https://bluejetty.ai/buoy/";
const page=(title,body)=>`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escape(title)} · Buoy</title><style>body{max-width:48rem;margin:auto;padding:2rem;color:#142d42;font:17px/1.6 system-ui}a{color:#15558c}article{border-bottom:1px solid #cedbe3;padding:1rem 0}</style><header><a href="${root}">Blue Jetty / Buoy</a></header><main><h1>${escape(title)}</h1>${body}</main></html>`;
export function writePublicCatalog(dir){
  mkdirSync(join(dir,"advisories"),{recursive:true});
  const entries=catalog.map(e=>({status:"published",ruleVersion:1,...e}));
  const url=e=>root+"advisories/"+e.id+".html";
  writeFileSync(join(dir,"advisories.json"),JSON.stringify({schemaVersion:1,advisories:entries.map(entry=>({entry}))},null,2));
  for(const e of entries) writeFileSync(join(dir,"advisories",e.id+".html"),page(e.title,`<p>${escape(e.priority)} · ${escape(e.status)} · revision ${e.revision}</p><p>${escape(e.confidence)}</p><p>${escape(e.action)}</p><p>Matched algorithms: ${e.algorithms.map(escape).join(", ")}. Observed operations: ${e.purposes.map(escape).join(", ")}.</p><a href="${escape(e.source)}">Primary source</a> · <a href="../advisories.html">All advisories</a>`));
  writeFileSync(join(dir,"advisories.html"),page("Cryptographic advisories",'<p>Compare reviewed guidance against an inventory with the free CLI. Each entry names its source, matching criteria and next engineering step.</p><a href="advisories.json">JSON</a> · <a href="advisories/rss.xml">RSS</a>'+entries.map(e=>`<article><a href="advisories/${e.id}.html">${escape(e.title)}</a><p>${escape(e.priority)}</p></article>`).join("")));
  writeFileSync(join(dir,"advisories","rss.xml"),`<?xml version="1.0"?><rss version="2.0"><channel><title>Buoy cryptographic advisories</title><link>${root}advisories.html</link><description>Reviewed cryptographic guidance</description>${entries.map(e=>`<item><guid isPermaLink="false">${e.id}-${e.revision}</guid><link>${url(e)}</link><title>${escape(e.title)} (${e.status})</title><description>${escape(e.action)}</description></item>`).join("")}</channel></rss>`);
}
