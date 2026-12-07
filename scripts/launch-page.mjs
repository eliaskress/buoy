import {cloudPlan} from "../src/cloud-pricing.mjs";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { browserBundle, pythonAsset, pythonAssetNames } from "../src/browser-build.mjs";
import { dashboardTemplate } from "../src/dashboard-template.mjs";

import {writePublicCatalog} from "./public-catalog.mjs";
import { writeEvaluation } from "./evaluation-page.mjs";
import { writePricingPage } from "./pricing-page.mjs";

const dir = process.argv[2];
if (!dir) throw Error("Supply a static output directory.");
mkdirSync(dir, { recursive: true });
const { name, version } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url)));
const archive = `${name}-${version}.tgz`;
const install = `npx --yes ${name}@${version} scan . --format json --output inventory.json`;
const release = `<section id="scan-repository"><h2>Generate your first inventory</h2><p>From your repository root, run the following with Node.js 22 or later. Install Python 3 to analyze Python sources.</p><pre>${install}</pre><p>Choose <strong>Open scan</strong> below and select inventory.json to inspect the findings and coverage. Save this file as your baseline before comparing another commit.</p>
<p><a href="https://registry.npmjs.org/${name}/-/${archive}">Download CLI v${version}</a> · <a href="evaluation.html">Explore the sample report</a> · <a href="advisories.html">Browse the catalog</a></p></section>
<section><h2>Enable continuous monitoring</h2><ol><li>Sign in to the <a href="https://bluejetty.ai/account#buoy">Blue Jetty dashboard</a>, open Buoy Cloud, start a trial or choose a subscription, then enroll a repository.</li><li>Save the generated repository key in GitHub Actions as <code>BUOY_REPO_KEY</code>. Set <code>BUOY_ORIGIN</code> to the origin provided by your workspace.</li><li>Add the workflow from the workspace and run it on your default branch. Check the last successful scan and enable advisory emails for the repository.</li></ol><a href="pricing.html">Review pricing and retained data</a></section>`;
const dashboard = dashboardTemplate();
const product = readFileSync(new URL("../web/product.html", import.meta.url),"utf8")
  .replaceAll("{{mark}}","data:image/png;base64,"+readFileSync(new URL("../web/buoy-mark.png",import.meta.url)).toString("base64"))
  .replaceAll("{{logo}}","data:image/png;base64,"+readFileSync(new URL("../web/bluejettylogo-transparent.png",import.meta.url)).toString("base64"))
  .replace("{{price}}","$"+cloudPlan.baseMonthlyCents/100).replace("{{extra}}","$"+cloudPlan.additionalRepositoryMonthlyCents/100).replace("{{included}}",String(cloudPlan.includedRepositories));
// Blue Jetty serves /buoy without a trailing slash. Root-based links keep
// assets and onboarding inside that mount on the canonical site.
writeFileSync(join(dir,"index.html"),process.argv.includes("--bluejetty") ? product.replace("<head>", '<head><base href="/buoy/">').replace('href="#pricing"', 'href="/buoy#pricing"') : product);
writePricingPage(dir, dashboard);
writeEvaluation(dir);
writePublicCatalog(dir);
let onboarding = dashboard.replace(/<title>.*?<\/title>/,"<title>Buoy onboarding · Blue Jetty</title>").replace(/<main><header>.*?<\/header>/,"<main><header><h1>Onboard your first repository</h1><p>Generate a local inventory, inspect the findings, then connect CI when you’re ready for monitoring.</p></header>").replace("</nav>",'<a href="index.html">Product overview</a></nav>').replace("<!-- public-release -->",release).replace("<!-- browser-scanner -->",'<script src="buoy-browser.js"></script>');
if(process.argv.includes("--bluejetty")){
  let index=0;
  onboarding=onboarding.replace(/<script([^>]*)>([\s\S]*?)<\/script>/g,(whole,attrs,body)=>{
    if(attrs.includes("src=")||attrs.includes("application/json")||!body.trim())return whole;
    const file="buoy-onboarding-"+(++index)+".js";
    writeFileSync(join(dir,file),body);
    return `<script src="${file}"></script>`;
  });
}
writeFileSync(join(dir,"onboarding.html"),onboarding);
writeFileSync(join(dir,"buoy-browser.js"),browserBundle());
mkdirSync(join(dir, "buoy-python"), { recursive: true });
for (const name of pythonAssetNames) writeFileSync(join(dir, "buoy-python", name), pythonAsset(name));
