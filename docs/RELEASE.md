# Release checklist

| Acceptance area | Local evidence | Remaining release work |
| --- | --- | --- |
| Repository scanner | JS/TS, Python and Go positive and negative fixtures. Manifest evidence, offline run, line-stable diff and skip handling. | Wider library/configuration coverage, cross-file analysis, additional lockfile variants, incremental scan cache and independent labeled corpus. |
| Reports | JSON, SARIF, CycloneDX 1.6 validation, CBOM metadata import and round-trip, source-aware policy review, searchable HTML with baseline comparison. | Customer policy packs, exception management, broader CBOM import coverage and expanded SARIF validation. |
| Monitoring | Running file-based monitor, atomic reports, PostgreSQL history and restart persistence. | Hosted notifications, assignment and migration workflow. |
| Workspace service | Scoped keys, workspace isolation, immutable revisions, replay checks, authenticated sync and retrieval. | Hosted identity onboarding, operational hardening and externally verified deployment. |
| Domain assessment | Allowlist, DNS pinning, certificate checks, time budget, rate limits and negative destination tests. | Authorized network handshake test on a public endpoint and deployment-level controls. |
| GitHub Actions | Composite action with optional baseline, repository CI workflow. | Execute on a hosted runner after repository publication. |
| Commercial sandbox | Test-mode-only Checkout, portal, signed webhook and subscription state handlers. | Dedicated Stripe sandbox transaction lifecycle, configurable multi-tier caps, production review. |
| Distribution | Standalone Git history, Apache-2.0 license, locked npm dependencies and packable CLI. | Confirm registry name ownership, publish reviewed repository and release package. |
| Language roadmap | P1 Java, .NET and Rust; P2 C/C++. | Build parser fixtures and adapters before advertising coverage. |

Local scope uses embedded PostgreSQL and the operator's Python rather than requiring a server install or packaging an interpreter. The proposed npm fallback is bjbuoy if the preferred name is unavailable. The product brand and CLI command are buoy.

## Coverage expansion

For Java, parse JCA/JCE/JSSE call sites and bind provider selection. For .NET, resolve System.Security.Cryptography and TLS option types through Roslyn. For Rust, begin with Cargo.lock capabilities and typed crypto constructors. For C/C++, use compilation-database-aware parsing for OpenSSL, BoringSSL and libsodium. Each adapter needs negative fixtures for aliases, wrappers, comments, shadowed symbols and unrelated packages, plus measured precision and recall before launch.

## Benchmark interpretation

The regression suite verifies individual evidence and isolation behaviors. Its assertions are targeted fixtures and do not establish ecosystem-wide precision, recall or post-quantum readiness. Establish labeled independent repositories and a versioned expected inventory before publishing accuracy claims.

## Local acceptance evidence

The 16-file hand-labeled regression corpus produced nine expected observations, zero additional observations and zero missed observations. The unit and integration suite also exercises the portable browser parser against the CLI, policy exports, tenant isolation, idempotent synchronization, incomplete scan preservation and workspace persistence across database restarts. A freshly packed tarball installed into an empty npm cache in offline mode and emitted a CycloneDX 1.6 BOM from a Python fixture. Network-bound release checks require a host that permits loopback listening and outbound HTTPS.

## Publish version 0.1.0

The public distribution name is `bjbuoy`. Run `bash scripts/release.sh` in a clean standalone Buoy checkout with Node.js 22+, npm publishing access and GitHub CLI access as eliaskress. The release publishes to eliaskress/buoy, waits for the verification workflow, publishes the tested archive to npm, verifies the public package integrity and npx command, then deploys the branded static site with GitHub Pages. A retry checks an existing version against the locally packed archive. The static site starts with an empty inventory and scans selected JavaScript and TypeScript files in the browser.

After editing the dashboard template, shared groups or logo, regenerate the directly served page with `node --input-type=module -e 'import {dashboardTemplate} from "./src/dashboard-template.mjs"; import {writeFileSync} from "node:fs"; writeFileSync("web/index.html", dashboardTemplate())'`. The test suite checks this page against the packaged template.

Repository-only publication is available with `bash scripts/release.sh --repo-only`. It runs the local checks, publishes the repository, waits for CI and verifies an anonymous clone. The default full release also publishes npm and GitHub Pages. Deploy hosted monitoring separately under the Blue Jetty Vercel team using the operations guide.
