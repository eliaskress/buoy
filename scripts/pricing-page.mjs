import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { cloudPlan, monthlyQuote } from "../src/cloud-pricing.mjs";

export function writePricingPage(directory, dashboard) {
  const { includedRepositories, baseMonthlyCents, additionalRepositoryMonthlyCents } = cloudPlan;
  const base = baseMonthlyCents / 100;
  const extra = additionalRepositoryMonthlyCents / 100;
  const shell = dashboard.split("</nav>")[0].replace(/<title>.*?<\/title>/,
    '<title>Buoy pricing · Open Source and Cloud | Blue Jetty</title><meta name="description" content="Compare free local cryptographic inventory with hosted repository monitoring and estimate the monthly cost for your team.">');
  // Embed the same pricing module so downloaded pages can calculate quotes offline.
  const pricingModule = readFileSync(new URL("../src/cloud-pricing.mjs", import.meta.url)).toString("base64");
  const calculator = readFileSync(new URL("../web/pricing-calculator.mjs", import.meta.url), "utf8")
    .replace("./cloud-pricing.mjs", "data:text/javascript;base64," + pricingModule);
  const pageShell = shell.replace("</style>", `
.plans{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,310px),1fr));gap:16px}
.plans section{display:flex;flex-direction:column;align-items:flex-start}
.plans section:last-child{border-top:3px solid var(--blue)}
.plans section>a{margin-top:auto}.cta{background:var(--blue);color:white;border-radius:8px;padding:9px 15px;text-decoration:none}
.cta:hover,.cta:focus-visible{background:var(--blue-dark);color:white}
#repository-count{width:7rem;margin:.5rem}#monthly-quote{font-weight:650}
footer{padding:12px 0 32px}nav{flex-wrap:wrap}
</style>`);
  const html = `${pageShell}<a href="onboarding.html">Repository scanner</a></nav><main>
<header><h1>Buoy pricing</h1><p>Scan a repository on your machine, or have Buoy track changes across your team’s repositories.</p></header>
<div class="plans"><section><h2>Buoy Open Source</h2><p><strong>Free forever.</strong> Scan locally as often as you need. Trace supported cryptographic operations to files and lines, compare inventories and export JSON, SARIF or a CycloneDX bill of materials.</p><a href="onboarding.html#scan-repository">Scan your first repository</a></section>
<section><h2>Buoy Cloud</h2><p><strong>Launch pricing · $${base}/month per workspace</strong> for ${includedRepositories} monitored repositories. Each additional repository costs $${extra}/month with the workspace owner’s approval. Prices are in USD before applicable taxes.</p><p>Your CI runs the scans. Buoy compares completed inventories so reviewers can see which operations changed and which repositories stopped reporting. Hosted monitoring is in pilot.</p><a class="cta" href="mailto:legal@bluejettyai.com?subject=Buoy%20Cloud%20pilot">Ask about the Cloud pilot</a></section></div>
<section><h2>Estimate your monthly subscription</h2><label for="repository-count">Monitored repositories</label> <input id="repository-count" type="number" min="0" step="1" value="${includedRepositories}"><p><output id="monthly-quote" for="repository-count" aria-live="polite">$${base}/month · 0 additional repositories ($0/month)</output></p><p>For example, 25 enrolled repositories cost $${monthlyQuote(25).totalCents / 100}/month. Local scans are free regardless of repository count.</p></section>
<section><h2>What leaves my CI environment?</h2><p>Hosted monitoring receives repository and commit identifiers, scan coverage, file paths, line numbers and detected operations. Source files stay in CI. A local scan works without an account.</p>
<h2>What counts as a monitored repository?</h2><p>A repository counts when you enroll it in hosted monitoring. A missed scan flags the repository for review. It stays enrolled until you disconnect it.</p></section><footer><a href="mailto:legal@bluejettyai.com?subject=Buoy%20support">Contact Blue Jetty about onboarding or billing</a></footer>
</main><script type="module">${calculator}</script></body></html>`;
  writeFileSync(join(directory, "pricing.html"), html);
}
