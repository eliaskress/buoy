# Buoy Signal local evaluation

Run `npm ci` and `npm run signal:local` from the standalone Buoy checkout with Node 22 or later. Open http://127.0.0.1:4175/signal. Startup creates a private evaluation workspace on first use and imports the pinned jshttp/etag inventory. Restarts reuse the database and event history. Press Ctrl+C to stop. Set PORT and BUOY_HOME to select a separate listener and state directory.

## Evaluate the workflow

1. Open the public example and follow the finding to index.js at the pinned commit. The SHA-1 call generates an entity tag. The reviewer still needs to determine how consumers use that tag.
2. Run `npm run signal:local -- inbox` to inspect private events. On macOS, `npm run signal:local -- copy-admin-key` copies the local evaluation workspace key. Paste it into the workspace form, then open the inbox. A read key also works for viewing. Credentials are stored under .buoy/signal-local with owner-only file permissions.
3. Select a decision and record why. A decision belongs to the original event and remains visible if new guidance arrives. Changes confined to line numbers preserve the review. A later material event can receive its own decision.
4. Open /advisories for the catalog, /advisories.json for machine-readable rules, or /advisories/rss.xml for the revision feed. Each article includes prior revisions and the primary source. Timestamps represent local publication, which can differ from the source date.
5. To reproduce the unchanged-code case in isolation, run `node --test tests/signal.test.mjs`. It saves an inventory, publishes a new rule, reviews the event, corrects the guidance and withdraws it. All three events point to the same original report. The test also exercises retry, partial inputs, line changes and cross-workspace access.

## Publish a reviewed rule locally

Copy an entry from the JSON catalog. Review the primary source and applicability criteria. The editor accepts the fields id, revision, ruleVersion, status, title, algorithms, purposes, priority, confidence, action and source. Match strings correspond to exact normalized scanner values. For an existing rule, increment revision. Increment ruleVersion for a matching logic change. Use published or withdrawn as the status. Describe withdrawal in the action. A new rule starts at revision 1.

Run `npm run signal:local -- publish reviewed-entry.json`. Publication stores the revision, reassesses the most recently received complete inventory for each repository, and records material events in one transaction. Publishing an identical revision is safe to retry. Public feeds carry only editorial content. Private events retain the normalized observation, snapshot ID, repository revision and coverage. Previously recorded source lines remain tied to that snapshot.

## Use the CLI offline

```sh
node src/cli.mjs scan ./my-repo --format json --output /tmp/buoy-inventory.json
node src/cli.mjs readiness /tmp/buoy-inventory.json
curl -fsS http://127.0.0.1:4175/advisories.json -o /tmp/buoy-catalog.json
node src/cli.mjs advisories /tmp/buoy-inventory.json --catalog /tmp/buoy-catalog.json
```

The readiness report groups observed signatures, key agreement, public-key encryption, recognized PQ primitives, explicit hybrid configuration, symmetric or digest evidence, and unresolved operations. The scanner recognizes literal Node key-pair algorithms and a limited set of explicitly configured Nginx hybrid groups. Static evidence cannot establish which protocol was negotiated. Empty results must be read alongside the coverage counts. See [scanner coverage](COVERAGE.md) for supported inputs and fixture provenance.

## Release boundary

This loopback release uses a single PGlite process and local inbox delivery. The editor key is independent of every workspace credential. Operational scale, production identity and billing integration for the new routes, hosted worker rollout, opt-in email delivery and consenting pilot acceptance remain release gates. Production should reuse the existing hosted baseline worker and mail queue. Before rollout, exercise batch and retry costs with representative workspace sizes. A continuously ingested external news feed, version-range dependency matching and a cross-library migration registry remain roadmap work.
