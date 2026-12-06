import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { matchAdvisories } from "../src/advisories.mjs";

export function writeEvaluation(dir) {
  const {version}=JSON.parse(readFileSync(new URL("../package.json",import.meta.url)));
  const raw = readFileSync(new URL("../examples/etag/inventory.json", import.meta.url),"utf8");
  const inventory = JSON.parse(raw);
  const example = name => JSON.parse(readFileSync(new URL("../examples/review/" + name + ".json", import.meta.url)));
  const before = example("etag-before").findings[0];
  const after = example("etag-after").findings[0];
  const comparison = example("etag-comparison");
  const signature = example("signing-readiness").groups["classical signature"][0];
  const signerSource = readFileSync(new URL("../examples/review/signing/signing.mjs", import.meta.url), "utf8");
  const [match] = matchAdvisories(inventory);
  const [location] = match.locations;
  const revision = "9b1e3e41df31cda4080833c187120b91a7ce8327";
  const source = "https://github.com/jshttp/etag/blob/" + revision + "/index.js#L" + location.line;
  writeFileSync(join(dir,"etag-inventory.json"),raw);
  writeFileSync(join(dir,"evaluation.html"),`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Evaluate Buoy on jshttp/etag · Blue Jetty</title>
<style>body{font:17px/1.55 system-ui;color:#11223e;max-width:52rem;padding:2rem 1.25rem;margin:auto}header{border-bottom:1px solid #b9c7dc;padding-bottom:1rem}h1{font-size:clamp(2rem,5vw,3.4rem);line-height:1.08}summary{cursor:pointer;font-weight:650}details{padding:1em 0;border-bottom:1px solid #dbe3ef}a{color:#164db4}pre{overflow:auto;background:#f1f5fb;padding:.8rem}</style>
<header><a href="https://bluejetty.ai/buoy">Blue Jetty / Buoy</a></header><main><h1>Why does an HTTP cache use SHA-1?</h1>
<p>Buoy scanned <strong>jshttp/etag v1.8.1</strong> and found a SHA-1 digest in the function that builds an HTTP entity tag. Here is how an engineer can review that finding.</p>
<details open><summary>Inspect the call site</summary><p><code>${location.file}:${location.line}</code> · ${location.library} · ${location.method} · ${location.algorithm}</p><p>The scanner observed a digest call. Reading the function shows that its output contributes to a cache validator. Whether callers use an ETag to make security decisions requires a separate review. <a href="${source}">Inspect the pinned source</a></p></details>
<details><summary>Review the applicable guidance</summary><p><strong>${match.title}</strong> · ${match.priority}</p><p>${match.confidence} ${match.action} <a href="${match.source}">Read the NIST guidance</a></p></details>
<details><summary>See what was inspected</summary><p>${inventory.coverage.analyzed} files analyzed, ${inventory.coverage.unsupported} unsupported files, ${inventory.coverage.excluded} excluded entries, ${inventory.coverage.skipped.length} skipped files. Excluded directories count once. This sample tests one digest in one revision.</p><a href="etag-inventory.json">Download the exact inventory</a> · <a href="https://github.com/eliaskress/buoy/blob/feature/advisory-evaluation/docs/COVERAGE.md">Coverage and reproduction steps</a></details>
<h2>Compare two real revisions</h2>
<p>In an earlier change, jshttp/etag switched the digest used to generate entity tags. <a href="https://github.com/jshttp/etag/compare/${comparison.base}...${comparison.head}">View both pinned revisions</a>.</p>
<details><summary>Before and after</summary><p>The full scans found <code>${before.algorithm}</code> at ${before.file}:${before.line} before the change and <code>${after.algorithm}</code> at ${after.file}:${after.line} afterward. Check clients that persist the old tag before rolling out this change.</p></details>
<details><summary>What the PR check reported</summary><p>${comparison.added.length} addition. Buoy withheld removals because the diff included unassessed files: ${comparison.skipped.join(", ")}. The full scans above provide the comparison across snapshots.</p></details>
<h2>What would a migration candidate look like?</h2><details><summary>Inspect a release-signing example</summary><p>This separate illustrative fixture signs a manifest. Buoy classified ${signature.algorithm} at ${signature.file}:${signature.line} as a classical signature. Identify every verifier and test its supported signature formats before changing the signer.</p><pre>${signerSource}</pre><a href="advisories/nist-pqc-signatures.html">Read the signature migration guidance</a></details>
<h2>Why Blue Jetty kept an MD5 implementation</h2><p>Two call sites generated persistent identifiers. Changing the hash would have assigned different IDs to existing records. Blue Jetty added compatibility tests covering the generator and its database migration.</p>
<h2>Evaluate your repository</h2><p>Run the free CLI from the repository you want to inspect.</p><pre>npx --yes bjbuoy@${version} scan . --format json --output inventory.json</pre><p>The example above uses the scanner revision that adds support for legacy CommonJS imports. <a href="https://github.com/eliaskress/buoy">Explore the scanner</a></p></main></html>`);
}
