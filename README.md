# buoy.

## Know the cryptography you use. Even the cryptography you didn’t write.

Cryptographic discovery, intelligence and continuous monitoring for modern software.

See where your code uses cryptography, trace each observation to its source, and compare it with the last complete scan.

Buoy is a standalone Blue Jetty project. It inventories supported cryptographic calls and declared libraries, preserves source locations, and shows what changed between repository revisions.

### Try the local advisory workspace

Run `npm run signal:local` and open http://127.0.0.1:4175/signal. Explore the pinned jshttp/etag example, publish reviewed guidance against saved inventories, and record an engineering decision in the workspace inbox. [Local evaluation guide](docs/SIGNAL-LOCAL.md)

### Scan a repository

Release command for the public npm package:

```sh
npx bjbuoy scan .
```

Use Node.js 22 or later. Python sources also require Python 3. For a cryptographic bill of materials, add `--format cbom`. Source files stay on your machine during a local scan.

To include inherited cryptography in an installed npm project, use:

```sh
npx --yes bjbuoy@0.3.0 scan . --include-dependencies
```

Buoy follows your npm lockfile to installed runtime packages and reports inherited calls with package versions and dependency paths. This mode requires a current npm v2/v3 lockfile, defaults to depth four, and reports when files or packages were skipped. See the [coverage guide](docs/COVERAGE.md#installed-npm-dependencies) for supported inputs and limits.

### Hosted monitoring

Buoy Open Source is free forever. Buoy Cloud launch pricing is $29 per workspace per month for ten enrolled repositories, plus $3 per month for each additional repository the workspace owner approves. Prices are in USD before tax. Hosted monitoring is in pilot. CI runs the scans and sends Buoy inventory metadata, including repository identifiers, paths, lines and detected operations. Source files stay in CI.

[Estimate your monthly price](https://buoy-beryl.vercel.app/pricing.html) · [Contact Blue Jetty about a pilot](mailto:legal@bluejettyai.com?subject=Buoy%20Cloud%20pilot)

### Run from source

Install Node.js 22 or later and Python 3, then run these commands from the Buoy checkout. Installation needs the package registry once. Local scans work offline.

```sh
npm ci --ignore-scripts
node src/cli.mjs scan /path/to/repository
node src/cli.mjs monitor /path/to/repository .buoy/dashboard
```

Open `.buoy/dashboard/index.html` in a browser. Select **Scan source files** to inspect individual JavaScript, TypeScript, Go, Java, Kotlin and Swift files directly on your device. The HTTP(S) dashboard also scans Python locally with a bundled WebAssembly runtime. Use **Open scan** to import a CLI inventory. **Export JSON** saves the current inventory. The monitor checks the source every 30 seconds, saves changed inventories in embedded PostgreSQL and atomically replaces the dashboard after each successful scan. Refresh the page to see the latest check. Ctrl-C stops monitoring. Use a private output directory outside the scanned source, or an excluded directory such as `.buoy`. Add `--once` for a scheduled job. The dashboard works directly from disk.

### Inspect and export

```sh
node src/cli.mjs scan . --format json > /tmp/current.json
node src/cli.mjs diff /tmp/baseline.json /tmp/current.json --fail-on-additions
node src/cli.mjs scan . --format cbom > /tmp/cbom.json
node src/cli.mjs scan . --format sarif > /tmp/inventory.sarif
node src/cli.mjs scan . --format policy
npm test
```

JSON preserves source file, line, API, algorithm when resolved, evidence and coverage. SARIF reports informational observations. CycloneDX 1.6 describes algorithm assets, libraries and dependencies. The policy report lists the rule version, rationale and references for review. Exit 0 indicates success, 1 indicates newly added observations when requested, and 2 indicates an error or incomplete scan. A declared library is a capability. A static call is evidence about source code. Runtime negotiation is a separate observation.

### Local workspace API

Run `npm run workspace:init` once while the API is stopped. Buoy writes read, write and administration keys to a mode-0600 file under `.buoy`. Then run `npm start` and open http://127.0.0.1:4173. Expand **Connect a local workspace** to load repository history with a workspace read key. Supply the credentials file path printed by initialization to upload a normalized inventory.

```sh
BUOY_CREDENTIAL_FILE=.buoy/WORKSPACE-ID.json node src/cli.mjs sync /path/to/repository owner/repo revision-id
```

The API stores immutable revisions, scopes reads to the workspace, and accepts exact retries. The local monitor keeps its own PostgreSQL directory. Keep one process per data directory. Back up the whole directory after a clean shutdown. The serving process binds loopback. The HTTP API and dashboard share an origin. See [OpenAPI](web/openapi.json) and [operations](docs/OPERATIONS.md).

Pass `--output inventory.json` to save a scan atomically. `--policy minimum-tls-version --fail-on policy-violation` makes explicitly configured TLS 1.0 or 1.1 fail the CI policy. Use `rescore inventory.json` to apply the bundled policies to a saved scan. The HTTP API accepts CycloneDX CBOM imports at `POST /v1/cboms` and returns imported component metadata at `GET /v1/cboms/{id}`.

### CI

The composite action in `action.yml` scans the checkout, exposes the normalized inventory file path as an output, and optionally compares a supplied baseline. Use Node 22+ and Python 3 on the runner. Pin the Buoy action to the reviewed commit when consuming it from another repository. The workflow in this repository runs the tests and invokes the action.

### Current coverage

| Input | Evidence |
| --- | --- |
| JavaScript / TypeScript | Compiler-bound Node crypto imports, aliases and common CommonJS bindings. Selected Web Crypto, JOSE, JWT, CryptoJS and forge calls. Literal algorithms and unresolved calls are distinguished. |
| React Native | Selected Expo Crypto and QuickCrypto calls in JavaScript and TypeScript. |
| Android | Selected JCA/JCE calls in Java and Kotlin, including explicit AndroidKeyStore selection. |
| iOS | Selected CryptoKit and Security calls in Swift. |
| Python | Isolated Python AST analysis for hashlib, hmac and selected cryptography, PyCryptodome, PyJWT, OpenSSL and TLS APIs. Explicit imports and aliases are supported. |
| Go | Token-based analysis of selected standard library crypto constructors and functions, including import aliases. |
| Dependency manifests | Selected direct declarations and npm, pnpm, Yarn, Pipenv, Poetry, uv and Go lockfile records. |
| Configuration and certificates | Selected Nginx, Apache and OpenSSH directives, plus PEM certificate public-key types. |
| TLS endpoint | Authorized, allowlisted hostname, one verified TLS handshake, certificate public key, expiry and negotiated cipher. |

The scanner respects directory-level .gitignore and .buoyignore rules, skips hidden and generated directories and symlinks, and reports skipped supported sources. File-size limit is 1 MiB. Go coverage is lexical. Wrappers, runtime-loaded modules, transitive dependency graphs, configuration formats, and cross-file dataflow require further coverage. A repository with zero observations can still use cryptography.

Apache-2.0. Current release status and open acceptance criteria are in [the release checklist](docs/RELEASE.md).

The CLI and dashboard group observations by application source, scripts/tests, generated/output files, configuration, dependency evidence and other source. Groups use file paths and evidence type; they describe repository location, not runtime reachability. Opening an earlier inventory applies the same grouping without rescanning. Node randomBytes and timingSafeEqual calls report their API and purpose without assigning an algorithm. A rescan is required to detect newly supported APIs.

### Catch weakened key validation on a pull request

Copy [.github/workflows/key-validation.yml](.github/workflows/key-validation.yml) into the same directory in your repository. To block merges, require **Buoy key validation** in your branch rules. The check reads Git blobs locally and annotates the affected line. It needs read access to the repository and runs without a Buoy account or repository key.

For example, a 64-character string can still contain a non-hexadecimal character. Replacing a full hex check with a length check before `Buffer.from(key, "hex")` can silently truncate the decoded key. Buoy compares the PR head with its merge base and flags the loss of a recognized guard. This first rule covers direct hex decoding of named key variables or key-handling functions in JavaScript and TypeScript. It recognizes inline anchored 64-hex regex guards that throw or return. Moving validation into a helper can require human review. A passing check covers this rule only.

Use `buoy pr-inventory <base-sha> <head-sha>` to compare cryptographic observations in changed JavaScript, TypeScript, Python, Go, Java, Kotlin and Swift files. Install Python 3 for Python coverage. Add `--fail-on-additions` to require review whenever Buoy detects a new observation. The report lists unassessed files and withholds removals when coverage is incomplete. It also calls out newly observed MD5 or SHA-1 digests and explicit AES-ECB selections where supported. Use `--fail-on-regressions` to require review for those signals.

### Alert on a production commit without a scan

For a repository enrolled in hosted monitoring, install [the scan workflow](examples/buoy-monitor.yml) and [the deployment receipt workflow](examples/buoy-deployment.yml) in `.github/workflows/`. Set the repository secret `BUOY_REPO_KEY` and repository variable `BUOY_ORIGIN` to your monitoring endpoint (for the Blue Jetty gateway, `https://bluejetty.ai/buoy`). The receipt workflow expects a successful GitHub deployment status for the production environment. If your deployer does not emit this event, send the same JSON from the successful promotion step, with the full Git SHA of the artifact actually deployed. A push to a production branch alone cannot establish that it shipped.

Buoy checks that exact SHA against complete, successful monitoring scans for the enrolled repository. After a 15-minute grace period the delivery job queues an email to the repository’s configured recipient. The job runs every 15 minutes, so a healthy service normally sends the alert 15–30 minutes after receipt. A late matching scan clears the outstanding revision and cancels any email still queued. Duplicate receipts share one alert per repository and SHA within the configured history window. The administrator’s monitor listing includes the count of uncovered deployments and the most recent uncovered SHA.

**Hosted rollout.** Run `node scripts/migrate-hosted.mjs` against the intended Buoy database before deploying the API and delivery job. The migration seeds coverage from each monitor’s current successful baseline. For an older deployed commit, submit a fresh monitoring scan to establish coverage. Verify with a sandbox deployment receipt before enabling the workflow for customers.

### Evaluate detection and advisory matching

Read the [coverage matrix](docs/COVERAGE.md), reproduce the [jshttp/etag inventory](examples/etag/inventory.json), and run `node src/cli.mjs advisories inventory.json` to see matched guidance and a proposed engineering task. The static site includes an account-free example at `evaluation.html`. Hosted repositories can opt into advisory matches in the workspace. The delivery worker checks the retained baseline when the reviewed catalog changes, even between scans.

[License](LICENSE) · [Release history](https://github.com/eliaskress/buoy/commits/main/) · [Security reporting](SECURITY.md)
