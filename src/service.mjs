import { dashboardTemplate } from "./dashboard-template.mjs";
import { browserBundle, pythonAsset } from "./browser-build.mjs";
import { assessHost } from "./tls.mjs";
import { cbom, policies } from "./exports.mjs";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { identity, record, RequestError } from "./store.mjs";
const json = (body, status = 200) =>
  Response.json(body, {
    status,
    headers: {
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    },
  });
export function api(
  db,
  {
    signal = null,
    authorizedHosts = [],
    payments = null,
    requireMonitoringSubscription = false,
  } = {},
) {
  let active = 0;
  const recent = new Map();
  return async (request) => {
    try {
      const url = new URL(request.url),
        path = url.pathname;
      if (signal) {
        const response = await signal.route(request, path);
        if (response) return response;
      }
      if (path === "/buoy-browser.js" && request.method === "GET")
        return new Response(browserBundle(), {
          headers: {
            "content-type": "text/javascript",
            "x-content-type-options": "nosniff",
          },
        });
      if (path.startsWith("/buoy-python/") && request.method === "GET") {
        const name = path.slice("/buoy-python/".length);
        const asset = pythonAsset(name);
        if (asset) return new Response(asset, {
          headers: {
            "content-type": name.endsWith(".mjs") ? "text/javascript" : name.endsWith(".wasm") ? "application/wasm" : "application/octet-stream",
            "x-content-type-options": "nosniff",
          },
        });
      }
      if (path === "/" && request.method === "GET")
        return new Response(
          dashboardTemplate().replace(
            "<!-- browser-scanner -->",
            '<script src="buoy-browser.js"></script>',
          ),
          {
            headers: {
              "content-type": "text/html; charset=utf-8",
              "cache-control": "no-store",
              "referrer-policy": "no-referrer",
            },
          },
        );
      if (
        path === "/v1/billing/webhook" &&
        request.method === "POST" &&
        payments
      )
        return json(
          await payments.webhook(
            db,
            await request.text(),
            request.headers.get("stripe-signature"),
          ),
        );
      if (path === "/openapi.json" && request.method === "GET")
        return json(
          JSON.parse(
            readFileSync(
              new URL("../web/openapi.json", import.meta.url),
              "utf8",
            ),
          ),
        );
      const auth = request.headers.get("authorization") ?? "";
      const user =
        auth.startsWith("Bearer ") && (await identity(db, auth.slice(7)));
      if (!user) return json({ error: "API key required." }, 401);
      if (path.startsWith("/v1/billing/")) {
        if (user.scope !== "admin")
          return json({ error: "Workspace administration required." }, 403);
        if (!payments)
          return json({ error: "Stripe sandbox is unconfigured." }, 503);
        if (path === "/v1/billing/status" && request.method === "GET")
          return json(await payments.status(db, user.workspace));
        if (
          ["/v1/billing/checkout", "/v1/billing/portal"].includes(path) &&
          request.method === "POST"
        )
          return json({
            url: await payments.session(
              db,
              user.workspace,
              path.endsWith("/portal"),
            ),
          });
        return json({ error: "Resource not found." }, 404);
      }
      if (
        request.method === "POST" &&
        ["/v1/scans", "/v1/inventories"].includes(path)
      ) {
        if (user.scope !== "write")
          return json({ error: "Write key required." }, 403);
        if (
          requireMonitoringSubscription &&
          (!payments || !(await payments.status(db, user.workspace)).active)
        )
          return json({ error: "Monitoring subscription required." }, 402);
        const data = await request.json().catch(() => {
          throw new RequestError(400, "Invalid JSON.");
        });
        const save = tx => record(tx,user.workspace,data?.repository,data?.revision,data?.inventory);
        if (!signal) return json(await save(db),201);
        return json(await db.transaction(async tx => {
          const result = await save(tx);
          await signal.scoreRepository(tx,user.workspace,data.repository);
          return result;
        }),201);
      }
      if (request.method === "POST" && path === "/v1/domain-assessments") {
        if (user.scope !== "write")
          return json({ error: "Write key required." }, 403);
        const last = recent.get(user.workspace) ?? 0;
        if (active >= 2 || Date.now() - last < 60000)
          return json({ error: "Retry later." }, 429);
        const data = await request.json().catch(() => null);
        if (data?.authorized !== true)
          return json({ error: "Authorization required." }, 422);
        recent.set(user.workspace, Date.now());
        active++;
        try {
          const observation = await assessHost(data.hostname, authorizedHosts);
          const id = randomUUID();
          await db.query("INSERT INTO assessments VALUES ($1,$2,$3::jsonb)", [
            id,
            user.workspace,
            JSON.stringify(observation),
          ]);
          return json({ id, ...observation }, 201);
        } finally {
          active--;
        }
      }
      if (path === "/v1/cboms" && request.method === "POST") {
        if (user.scope !== "write")
          return json({ error: "Write key required." }, 403);
        const { importCbom } = await import("./cbom-import.mjs");
        const data = await request.json().catch(() => null);
        return json(await importCbom(db, user.workspace, data), 201);
      }
      if (request.method !== "GET")
        return json({ error: "Unsupported method." }, 405);
      if (path === "/v1/policies") return json(policies);
      const assessment = path.match(
        /^\/v1\/domain-assessments\/([a-f0-9-]{36})$/,
      );
      if (assessment) {
        const row = (
          await db.query(
            "SELECT observation FROM assessments WHERE workspace=$1 AND id::text=$2",
            [user.workspace, assessment[1]],
          )
        ).rows[0];
        return row
          ? json(row.observation)
          : json({ error: "Resource not found." }, 404);
      }
      const cbomId = path.match(/^\/v1\/cboms\/([a-f0-9-]{36})$/);
      if (cbomId) {
        const row = (
          await db.query(
            "SELECT id,content_hash,imported_at,components FROM cbom_imports WHERE workspace=$1 AND id::text=$2",
            [user.workspace, cbomId[1]],
          )
        ).rows[0];
        return row ? json(row) : json({ error: "CBOM import not found." }, 404);
      }
      const offset = Number(url.searchParams.get("offset") ?? 0);
      if (!Number.isSafeInteger(offset) || offset < 0)
        return json({ error: "Invalid offset." }, 400);
      if (
        path === "/v1/algorithms" ||
        path === "/v1/findings" ||
        /^\/v1\/findings\/[a-f0-9]{64}$/.test(path)
      ) {
        const base = `WITH latest AS (SELECT DISTINCT ON(repository) repository,inventory FROM reports WHERE workspace=$1 ORDER BY repository,recorded_at DESC,id),
            observations AS (SELECT repository, f FROM latest CROSS JOIN LATERAL jsonb_array_elements(inventory->'findings') f)`;
        if (path === "/v1/algorithms")
          return json(
            (
              await db.query(
                base +
                  " SELECT f->>'algorithm' AS algorithm,count(*)::int AS observations FROM observations WHERE f->>'algorithm' IS NOT NULL GROUP BY algorithm ORDER BY algorithm LIMIT 100 OFFSET $2",
                [user.workspace, offset],
              )
            ).rows,
          );
        const id = path.startsWith("/v1/findings/")
          ? path.slice("/v1/findings/".length)
          : null;
        const rows = (
          await db.query(
            base +
              " SELECT repository,f AS finding FROM observations WHERE ($2::text IS NULL OR f->>'id'=$2) AND ($3::text IS NULL OR f->>'algorithm'=$3) AND ($4::text IS NULL OR repository=$4) ORDER BY repository,f->>'id' LIMIT 100 OFFSET $5",
            [
              user.workspace,
              id,
              url.searchParams.get("algorithm"),
              url.searchParams.get("repository"),
              offset,
            ],
          )
        ).rows;
        if (id && !rows.length)
          return json({ error: "Finding not found." }, 404);
        return json(rows);
      }
      if (path === "/v1/repositories")
        return json(
          (
            await db.query(
              "SELECT repository, count(*)::int AS scans, max(recorded_at) AS latest FROM reports WHERE workspace=$1 GROUP BY repository ORDER BY repository LIMIT 100 OFFSET $2",
              [user.workspace, offset],
            )
          ).rows,
        );
      const history = path.match(/^\/v1\/repositories\/([^/]+)\/history$/);
      if (history)
        return json(
          (
            await db.query(
              "SELECT id,revision,recorded_at FROM reports WHERE workspace=$1 AND repository=$2 ORDER BY recorded_at DESC,id LIMIT 100 OFFSET $3",
              [user.workspace, decodeURIComponent(history[1]), offset],
            )
          ).rows,
        );
      const scan = path.match(
        /^\/v1\/(?:scans|inventories|exports)\/([0-9a-f-]{36})$/,
      );
      if (scan) {
        const row = (
          await db.query(
            "SELECT inventory FROM reports WHERE workspace=$1 AND id::text=$2",
            [user.workspace, scan[1]],
          )
        ).rows[0];
        if (row) {
          if (
            path.startsWith("/v1/exports/") &&
            url.searchParams.get("format") === "cbom"
          ) {
            const { validateCbom } = await import("./validate-cbom.mjs");
            return json(validateCbom(cbom(row.inventory)));
          }
          return json(row.inventory);
        }
      }
      return json({ error: "Resource not found." }, 404);
    } catch (e) {
      return json(
        { error: e instanceof RequestError ? e.message : "Request failed." },
        e instanceof RequestError ? e.status : 500,
      );
    }
  };
}
