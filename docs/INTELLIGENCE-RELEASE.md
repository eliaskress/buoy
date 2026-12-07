# Buoy 0.2.0 release candidate

The local workspace is at http://127.0.0.1:4175/signal. See [local setup](SIGNAL-LOCAL.md) for the evaluation key, sample and catalog publication commands.

## CLI evaluation

Run these from the source checkout with Node 22 or later. Use a new directory for every export.

```sh
node src/cli.mjs pr-inventory BASE_SHA HEAD_SHA
node src/cli.mjs dependency-review package-lock.json
node src/cli.mjs readiness examples/etag/inventory.json
node src/cli.mjs assessment examples/etag/inventory.json --revision 9b1e3e41df31cda4080833c187120b91a7ce8327 --output ./etag-assessment
```

The PR command compares changed JavaScript, TypeScript, Python, Go, Java, Kotlin and Swift blobs and withholds removals when coverage is incomplete. Add --fail-on-additions for enforcement. Package review accepts npm package-lock JSON and CycloneDX JSON with package URLs. The bundled OSV snapshot covers selected npm, PyPI and Go advisories. Supply `--feed reviewed-osv.json` for other reviewed records, including Maven or Swift package identities. Unsupported version schemes and conflicting version evidence require verification. The refresh script requests only the curated public advisory IDs. The report directory contains private HTML, JSON and CycloneDX 1.6 files. Add --pdf if Python 3 and ReportLab are installed. Local migration decisions use the migration-review command and can be included with --reviews. Use the same source inventory when recording and exporting decisions.

## Hosted rollout

1. Apply the additive schema with scripts/migrate-hosted.mjs against the dedicated Buoy sandbox database. Confirm the project and environment before deployment.
2. Deploy the tested commit to Buoy sandbox. Enable BUOY_SIGNAL_ENABLED=1 there. Owners can opt in per repository. The scheduler compares saved complete baselines against the Git-reviewed catalog. An active entitlement is required to read the workspace inbox and to send mail.
3. Confirm a material revision generates one grouped message for the consenting workspace and recipient. Record the immutable commit, original report, queue event, delivery ID and inbox receipt. Verify a retry, a correction, a withdrawal, opt-out and cross-workspace denial. The current local tests use an injected mail transport.
4. To pause new delivery, disable BUOY_SIGNAL_ENABLED. This resumes legacy advisory processing and holds pending Signal digest messages. Preserve the history tables for rollback. Restore the flag to resume the queue.
5. Release the CLI before promoting a website or repository workflow that installs 0.2.0 by version. Confirm npx from an empty directory, canonical HTML/JSON/RSS, authenticated workspace access and hosted delivery in production.
6. Endpoint scheduling is a separate opt-in pilot. Configure BUOY_ENDPOINT_PILOT, an explicit hostname allowlist in BUOY_ENDPOINT_HOSTS and an operator-selected BUOY_ENDPOINT_LIMIT. The probe requires a customer DNS TXT record and rechecks it before each public HTTPS handshake.

See signal-benchmark.json for the local 1-, 10- and 30-repository batch measurements. Production delivery latency, provider spend and a customer's inbox receipt require a hosted pilot.
