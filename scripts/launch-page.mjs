import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { browserBundle } from "../src/browser-build.mjs";
import { dashboardTemplate } from "../src/dashboard-template.mjs";

import { writePricingPage } from "./pricing-page.mjs";

const dir = process.argv[2];
if (!dir) throw Error("Supply a static output directory.");
mkdirSync(dir, { recursive: true });
const { name, version } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url)));
const archive = `${name}-${version}.tgz`;
const install = process.argv.includes("--published") || process.env.VERCEL === "1"
  ? `npx ${name}@${version} scan .`
  : `npx --package /path/to/${archive} buoy scan .`;
const release = `<section id="scan-repository"><h2>Scan a repository</h2><p>Use Node.js 22 or later. Python analysis also requires Python 3.</p>
<p><a href="${archive}" download>Download the CLI package · v${version}</a></p>
<pre>${install}</pre>
<p><a href="pricing.html">Compare Open Source and Cloud pricing</a></p>
<details><summary>What Buoy found in Blue Jetty</summary><p>Two MD5 calls generated persistent identifiers also written by a database migration. Tracing those calls to their source led us to add compatibility tests that protect the existing IDs.</p></details></section>`;
const dashboard = dashboardTemplate();
writePricingPage(dir, dashboard);
writeFileSync(join(dir,"index.html"),dashboard.replace("<!-- public-release -->",release).replace("<!-- browser-scanner -->",'<script src="buoy-browser.js"></script>'));
writeFileSync(join(dir,"buoy-browser.js"),browserBundle());
