# What a Buoy scan covers

## Installed npm dependencies

Run `npx --yes bjbuoy@0.3.0 scan . --include-dependencies --format json` from the root of an npm project with a current v2/v3 lockfile and dependencies already installed. The scanner reads that project's installed runtime, optional and peer dependency graph and scans selected JS/TS source. It verifies package names and versions against the lockfile. It does not install dependencies, contact a registry or execute package code. Development-only dependencies are outside this graph. Linked packages and missing or differently resolved packages are reported as skips.

The default dependency depth is four, with a supported range of one to eight via `--dependency-depth`. The dependency walk is capped at 200 distinct installed package paths, 10,000 entries, and 32 MiB of source. Each installed path is scanned once using the first shortest dependency chain. Separate locations remain distinct, including multiple installed versions. The scanner includes packaged build and dist files, applies the file-size cap and generated-file rules, and uses package-local ignore files. Workspace links and other package managers are outside this mode.

JSON separates inherited findings with a `dependency` object that records the package coordinate, installed location, relationship, package-relative source path and chain. CBOM exports identify the corresponding versioned package. A package upgrade can preserve an operation's stable ID while appearing in the JSON diff's `dependencyUpdates`. Use the same scan depth for both inventories. Skips block comparison and synchronization. The Cloud ingestion code preserves provenance and rejects replacement of a dependency-aware baseline with a different depth or default scan. The monitoring example enables dependency scanning when you set `BUOY_INCLUDE_DEPENDENCIES=true` in repository variables. Before enabling this in an existing workspace, verify that its hosted API supports dependency inventories.

On the Express case-study fixture, both snapshots analyzed 22 dependency source files across 11 runtime packages. The scanner found the two cookie-signature observations automatically and also found an express-session digest used to compare serialized session state. The cookie-signature upgrade removed its SHA-1 digest observation and added timing-safe comparison. Signal still matched the separate express-session digest on the updated inventory. These are source observations, with runtime use and security applicability subject to review.

| Input | Evidence the scanner can collect | Where coverage ends |
|---|---|---|
| JavaScript and TypeScript, including JSX and TSX | Bound Node crypto and Web Crypto operations, selected CryptoJS, node-forge, jsonwebtoken and jose calls. Covers hashing, MAC, signing, verification, encryption, key generation and selected key derivation. Records random byte generation and timing-safe comparison. | Per-file analysis. Runtime imports, most wrappers and cross-file constants can hide usage. Unresolved algorithms stay unknown. Framework defaults can be invisible. |
| React Native JavaScript and TypeScript | Direct QuickCrypto imports using the selected Node-style method set, and Expo Crypto digest, AES-GCM and randomness calls. Recognizes selected Expo digest enum constants through named or namespace imports. Recognizes both packages in supported npm, Yarn and pnpm manifests and locks. | No Metro alias resolution or native bridge tracing. Runtime installation and platform behavior need separate evidence. |
| Android Java and Kotlin | Selected direct, package-qualified or explicitly imported JCA/JCE `getInstance` calls for digests, MACs, signature and cipher configuration, key establishment and derivation configuration, and key generation. Includes Kotlin import aliases and explicit AndroidKeyStore selection and SecureRandom configuration. | No compiler, Gradle, or device inspection. Provider and algorithm resolution are limited to visible literals. Cipher factory calls do not establish operation direction. |
| iOS Swift | Selected CryptoKit hash and AEAD calls, signing and agreement key constructors, and Security randomness, key operations and Keychain item calls. Resolves selected literal Security signature, ECDH and RSA-OAEP algorithms. | No generic CryptoKit HMAC resolution, indirect SDK wrappers, Objective-C, or runtime proof of key storage. |
| Python with Python 3 installed | Selected hashlib, hmac, cryptography, PyCryptodome, jwt, ssl and OpenSSL.crypto calls, plus selected randomness, comparison and key derivation APIs. | Module-level imports and supported aliases. Shadowed names may suppress a true finding. Parser failure appears under skipped files. |
| Go | Selected standard library digest, MAC, randomness, timing-safe comparison, cipher construction, signature, public-key encryption and key agreement APIs. | Token-based matching. Wrappers and unsupported library methods can be missed. |
| Package manifests and locks | Names from a curated crypto-package list in npm, Yarn, pnpm, Python and Go files. A lock can expose a transitive package. | No complete dependency graph, version-range matching, runtime reachability or proof that a dependency uses a primitive. |
| Configuration and certificates | Selected Nginx and Apache TLS settings, OpenSSH cipher and key-exchange declarations, and X.509 certificate public-key types. | A configuration declaration can differ from the deployed setting. Inheritance, includes, runtime overrides and negotiated parameters need verification. |
| Other inputs | Unsupported files count toward coverage. Oversized and unparseable supported inputs can appear under skipped files. | Hidden entries, symlinks, vendor and generated directories and ignore rules affect the denominator. A directory exclusion counts once. Zero findings can mean unsupported code. |

The exact selectors and accepted literals are in [JavaScript](../src/analyze.mjs), [Python](../src/python_adapter.py), [Go](../src/go.mjs), [native mobile rules](../src/mobile-rules.mjs), [configuration](../src/configuration.mjs) and [manifest detection](../src/manifests.mjs). Unsupported primitives, misuse of supported algorithms, package compromise and private key exposure can all escape discovery. The CLI and PR inventory check run the Swift, Java and Kotlin parsers in isolated Node processes. Files the parser cannot handle appear under skipped coverage.

| Workflow | Source coverage |
|---|---|
| CLI scan, baseline comparison, CBOM and local monitoring | Findings from all supported languages use the standard inventory format. |
| PR inventory | Compares changed JS/TS, Python, Go, Java, Kotlin and Swift files. Python requires Python 3. Go uses lexical analysis without validating compilation. Reports new legacy digest and AES-ECB evidence where detected. The separate hex key-validation rule covers JS/TS. |
| Hosted monitoring and advisory matching | A CI runner with the updated scanner submits normalized inventory metadata. Advisory results depend on matches in the reviewed catalog. |
| Browser dashboard | Direct scanning uses the same JS/TS, Go, Java, Kotlin and Swift rules as the CLI. The HTTP(S) dashboard runs the Python AST adapter in a same-origin Web Worker. Python uses the browser’s bundled runtime version. The disk-only dashboard can import Python findings from a CLI JSON inventory. |

## Reproduce the measurements

From this scanner checkout run the following commands with Node 22+, Git and Python 3. The authored benchmark counts expected observations, spurious observations and missed observations. Its precision and recall describe these fixtures only.

```sh
npm ci --ignore-scripts
node scripts/benchmark.mjs
npm test
git clone https://github.com/jshttp/etag.git etag-checkout
git -C etag-checkout checkout --detach 9b1e3e41df31cda4080833c187120b91a7ce8327
node src/cli.mjs scan etag-checkout --format json --output etag.json
diff -u examples/etag/inventory.json etag.json
node src/cli.mjs advisories etag.json
```

## Interpreting advisory matches

The [reviewed catalog](../src/advisories.mjs) matches the recorded operation and algorithm. Equivalent signatures and key agreement evidence can match the same guidance across ecosystems. Evidence from API factories and key constructors retains its original purpose and does not establish that the operation ran. Each match contains its source, revision, confidence explanation, next action and file locations. A digest by itself cannot establish an authentication or integrity weakness. A classic signature match opens a migration-planning task. An unmatched finding remains unassessed.

The hosted delivery job reevaluates enrolled repositories that opted into advisory email when a new catalog ships or their latest complete baseline changes. A maintainer must review and release guidance. Hosted matching uses the reviewed guidance catalog. The offline dependency review command separately compares reported package versions with a curated OSV snapshot.

## Data boundary

Local CLI scans and rescoring read local files. Installing with npx contacts the package registry. Hosted monitoring uploads repository and revision identifiers, scanner version, run metadata, coverage counts and normalized finding fields including relative file paths, lines, algorithm, method, library, purpose and evidence labels. These fields can reveal architecture. The standard upload excludes source text, environment values and private key material. Email can disclose matching locations to the configured recipient.

The hosted service checks repository-scoped keys, stores key digests, uses TLS certificate verification for the database connection and scopes workspace administration to an administrator credential. The delivery job prunes historical reports according to the configured retention period and retains the current baseline. Disconnecting a repository deletes its monitoring records and reports. Provider backup expiry is a separate lifecycle. See [example payload construction](../examples/buoy-monitor.yml), [normalization](../src/store.mjs) and [deletion and retention](../api/buoy.js).

### Example hosted scan payload

The standard CI workflow sends a scoped bearer credential as a header. A successful request body has this shape. The empty findings array represents a synthetic scan with zero observations.

```json
{"repository":"sample/app","revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","run":1,"attempt":1,"version":"0.1.0","status":"success","inventory":{"version":1,"adapter":"buoy-static-v1","coverage":{"analyzed":1,"unsupported":0,"excluded":0,"skipped":[]},"findings":[]}}
```

Workspace administrators can also POST `{"operation":"advisory-preference","id":"<monitor UUID>","advisoryAlerts":true}` to the same authenticated monitor management endpoint used for enrollment. Set the preference to false to stop future advisory emails and cancel unsent notices.

Use `buoy scan . --explain-coverage --format json` to see why the CLI omitted entries.
The local report groups unsupported files by extension and exclusions by rule source
and entry type. Each excluded directory counts once. Its contents are never enumerated.
Skipped supported files have individual reasons in `coverage.skipped`.
