# Operations and engineering

## Storage and authentication

The offline monitor stores PostgreSQL data under the selected output directory and rewrites the static report with an atomic rename. Concurrent monitoring processes require separate output directories. Each scan is identified by its repository, revision and normalized findings. A failed scan preserves the previous complete inventory. An empty successful inventory is valid. Fingerprints use the path, library, operation, algorithm and occurrence number. Renames appear as removal and addition.

The optional local service uses PGlite, an embedded PostgreSQL runtime, so a developer can run history and isolation tests without Docker. BUOY_HOME selects its private data directory. Credentials are generated randomly. The database retains credential digests. Treat the local credentials file and exports as private. To revoke a compromised credential, stop the API and remove its digest from the credentials table using an offline administrative connection. Source code stays on the scanning host. Paths and algorithm metadata are sent only by explicit sync. The local service is scoped for a trusted machine.

On a machine that blocks local listening sockets, use the same authenticated request handler directly. Stop the HTTP service first, set BUOY_CREDENTIAL_FILE and run `node src/local-api.mjs GET /v1/repositories`. For ingestion, pass POST, /v1/scans and the path to a JSON request body. The static monitor uses a separate database and can continue running.

## TLS observations

Set BUOY_AUTHORIZED_HOSTS to a comma-separated list of hostnames whose owners have authorized assessment. POST /v1/domain-assessments requires a workspace write key and JSON containing hostname and authorized=true. Only HTTPS on port 443 is supported. The service resolves IPv4 records, checks every address, connects to one checked address, verifies the hostname through SNI and limits concurrency, duration and frequency. One handshake shows only the selected configuration. TLS authentication, cipher suite and ephemeral group are reported separately.

## Sandbox billing

Set BUOY_STRIPE_TEST_KEY, BUOY_STRIPE_WEBHOOK_SECRET and BUOY_STRIPE_PRICE for a dedicated Stripe test account. Configure Checkout and the Billing Portal in that account. The local return URL uses the configured port. The admin key can retrieve a checkout session, portal session or current entitlement through the billing endpoints. Webhooks require a current signature over the raw request body. Duplicate event identifiers are recorded once. Access is computed from current Stripe state. BUOY_REQUIRE_SUBSCRIPTION=1 applies subscription checks to API inventory ingestion. Local scans and CBOM exports work independently. Checkout, payment failure, upgrade, downgrade and cancellation still require end-to-end Stripe sandbox verification before commercial release.

## Rule and adapter development

Register a source adapter in src/source-adapter.mjs. Emit file, line, library, method, purpose, normalized algorithm or null, and evidence. Parse source as data. Never copy a private key, literal of unknown meaning, arbitrary source line or environment value into a finding. Include positive, misleading-text, shadowing, dynamic-input and exclusion fixtures. Add purpose-specific review rules to src/policies.json with a stable identifier, revision, scope, recommended review and primary references. Changing policy can be tested against an existing normalized report using assess().

## Export validation

The bundled schema retains the CycloneDX 1.6 validation constraints. Non-validation annotations were removed and wrapped prose normalized. The SPDX identifier and signature reference branches reject all values because the exporter does not emit those structures. Ajv validates the output before the CLI or API returns it. The schema is derived from the Apache-2.0 CycloneDX specification. Upstream source https://github.com/CycloneDX/specification/blob/1.6/schema/bom-1.6.schema.json

## Threat model and quality limits

The local scanner reads selected files and calls the installed Python interpreter in isolated mode. It never builds the repository. Scan a stable checkout under a trusted operating-system account. Symlink entries are skipped; concurrent malicious filesystem mutations and OS-level compromise are outside the tested boundary. The TLS service permits a bounded single handshake per authorized hostname. Keep raw source, environment files, local data directories, keys, reports and internal commercial planning outside a public Git release. Validate operational backups, key rotation, multiple-instance behavior, abuse controls and independent security review before a hosted rollout.

## Container launch

Build with `docker build -t buoy-local .`. Create a data volume using `docker volume create buoy-data`. Initialize it with `docker run --rm -v buoy-data:/home/node/.buoy buoy-local node src/server.mjs init`. Then run `docker run --rm -p 127.0.0.1:4173:4173 -v buoy-data:/home/node/.buoy buoy-local`. The port mapping restricts the published endpoint to the host loopback interface. For a production deployment, supply a reviewed TLS ingress, account onboarding, backups, limits, retention policy and a verified service health check. The local container image still requires a Docker-enabled release check.

## Portable dashboard

Run `node scripts/portable-dashboard.mjs /path/to/repository Buoy.html` to build one self-contained browser application with the selected inventory and the JavaScript, TypeScript, Go, Java, Kotlin and Swift source adapters embedded. The report contains repository paths. The operator controls who receives it. Selected source files are analyzed on the device. For full-directory scans, use the CLI and import the resulting JSON with Open scan. Direct Python scans are available on the HTTP(S) dashboard, which serves the worker and runtime assets from the same origin. Use browser policies that permit same-origin module workers and WebAssembly on the scanner page.

A write credential can be stored locally with `buoy auth login` using BUOY_WRITE_KEY or a key supplied through standard input. The saved key is bound to BUOY_API_URL. `buoy auth logout` clears the local session. Explicit `buoy scan . --upload-findings` requires BUOY_REPOSITORY and BUOY_REVISION. Sync accepts only complete inventories.

## Blue Jetty Vercel deployment

Import the standalone repository into a dedicated Buoy project in the Blue Jetty Vercel team. Use the repository root, Node 22+, and the checked-in Vercel configuration. The default page includes the scanner and the hosted workspace at `/workspace.html`. The GitHub Pages build provides the public scanner only.

Provision a dedicated TLS PostgreSQL database. Configure `BUOY_DATABASE_URL`, `BUOY_PUBLIC_ORIGIN` (exact HTTPS origin without a trailing slash), `BUOY_STRIPE_MODE` (test or live), `BUOY_STRIPE_KEY`, `BUOY_STRIPE_PRICE`, `BUOY_STRIPE_WEBHOOK_SECRET`, `BUOY_REPOSITORY_LIMIT`, `BUOY_HISTORY_DAYS`, `CRON_SECRET`, `RESEND_API_KEY` and `BUOY_MAIL_FROM` as scoped project environment variables. Use a verified sending address. Keep preview and production databases, credentials and Stripe objects separate. Use a Vercel plan that supports the configured 15-minute cron schedule. The customer workflow scans daily and on default-branch pushes. After 30 hours without a complete scan a monitor becomes overdue. Active baselines persist until replacement or explicit disconnection.

Run `node scripts/hosted-workspace.mjs "Workspace name" /private/directory/workspace.json` against that database to initialize schema and issue an administrator key. Deliver the admin key privately to the workspace owner. They can open the hosted workspace, review checkout in Stripe, enroll a repository and copy its key into GitHub Actions. The key rotation control replaces the existing repository key immediately. Disconnecting removes the monitor, its deliveries and repository inventory history. Configure Stripe's billing portal and signed webhook endpoint at `/v1/billing/webhook`. Verify failed payment, cancellation and reactivation in a dedicated Stripe test account before live checkout. The server checks the current Stripe subscription when enrolling, ingesting or delivering changes.

Configure backups for the hosted database and restore a backup into an isolated database before inviting a customer. Verify workspace isolation, last successful revision, retained baseline and repository key lookup there. Keep alert delivery and live billing disabled on a restore drill. Exercise the registered cron in preview with test delivery credentials, verify a real email arrives, and monitor cron failures in Vercel. Record approved support contact, pricing, allowance and retention before selling a plan.

## Operator-assisted no-card trial

Initialize the hosted schema with the existing workspace provisioning command before setting `BUOY_TRIALS_ENABLED=1` for an environment. The workspace administrator can start one 14-day trial covering up to ten monitored repositories. The database clock controls expiration. Repeated requests preserve the original deadline. Trial enrollment does not create a Stripe customer or collect a payment method. Repository enrollment, ingestion and notification delivery check current access. Verify the flow in sandbox before enabling it for customer workspaces. A complete customer pilot also needs a scheduled delivery job and verified sender.
