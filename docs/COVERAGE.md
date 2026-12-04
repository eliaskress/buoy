# What a Buoy scan covers

| Input | Evidence the scanner can collect | Where coverage ends |
|---|---|---|
| JavaScript and TypeScript, including JSX and TSX | Bound Node crypto and Web Crypto operations, selected CryptoJS, node-forge, jsonwebtoken and jose calls. Covers hashing, MAC, signing, verification, encryption, key generation and selected key derivation. Records random byte generation and timing-safe comparison. | Per-file analysis. Runtime imports, most wrappers and cross-file constants can hide usage. Unresolved algorithms stay unknown. Framework defaults can be invisible. |
| Python with Python 3 installed | Selected hashlib, hmac, cryptography, PyCryptodome, jwt, ssl and OpenSSL.crypto calls. | Module-level imports and supported aliases. Shadowed names may suppress a true finding. Parser failure appears under skipped files. |
| Go | Selected constructors and calls in crypto/sha1, sha256, sha512, md5, aes, rsa and ed25519. | Token-based matching. Wrappers and unsupported library methods can be missed. |
| Package manifests and locks | Names from a curated crypto-package list in npm, Yarn, pnpm, Python and Go files. A lock can expose a transitive package. | No complete dependency graph, version-range matching, runtime reachability or proof that a dependency uses a primitive. |
| Configuration and certificates | Selected Nginx and Apache TLS settings, OpenSSH cipher and key-exchange declarations, and X.509 certificate public-key types. | A configuration declaration can differ from the deployed setting. Inheritance, includes, runtime overrides and negotiated parameters need verification. |
| Other inputs | Unsupported files count toward coverage. Oversized and unparseable supported inputs can appear under skipped files. | Hidden entries, symlinks, vendor and generated directories and ignore rules affect the denominator. A directory exclusion counts once. Zero findings can mean unsupported code. |

The exact selectors and accepted literals are in [JavaScript](../src/analyze.mjs), [Python](../src/python_adapter.py), [Go](../src/go.mjs), [configuration](../src/configuration.mjs) and [manifest detection](../src/manifests.mjs). Unsupported primitives, misuse of supported algorithms, package compromise and private key exposure can all escape discovery. The browser scanner has a separate implementation. This matrix and benchmark describe the Node CLI.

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

The [reviewed catalog](../src/advisories.mjs) matches the recorded operation and algorithm. Each match contains its source, revision, confidence explanation, next action and file locations. A digest by itself cannot establish an authentication or integrity weakness. A classic signature match opens a migration-planning task. An unmatched finding remains unassessed.

The hosted delivery job reevaluates enrolled repositories that opted into advisory email when a new catalog ships or their latest complete baseline changes. A maintainer must review and release guidance. This version does not consume a live vulnerability feed, determine affected package versions or establish vendor support for a post-quantum replacement.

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
