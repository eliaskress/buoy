import { readFileSync, writeFileSync } from "node:fs";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { join } from "node:path";
import {
  initializeSignal,
  publish,
  scoreRepository,
  currentCatalog,
} from "./signal.mjs";
import { identity, RequestError } from "./store.mjs";
import { matchAdvisories } from "./advisories.mjs";

const escape = (v) =>
  String(v).replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
const page = (title, body) =>
  new Response(
    `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>${escape(title)} · Buoy</title><style>
*{box-sizing:border-box}body{margin:0;color:#152d38;background:#f6f8f6;font:17px/1.55 system-ui}main,nav{max-width:900px;margin:auto;padding:24px}header{background:#0d3042;color:white}nav,section{display:flex;gap:20px;align-items:center;flex-wrap:wrap}nav strong{margin-right:auto}nav a{color:white}h1{font-size:clamp(36px,6vw,62px);line-height:1.08;letter-spacing:-.05em;margin:.55em 0}h2{margin-top:1.8em}article,form{padding:20px 24px;margin:14px 0;background:white;border:1px solid #cbd8d9;border-radius:10px}article h3{margin:0}a{color:#005e80}button,input{font:inherit;padding:8px 14px;border-radius:5px;border:1px solid #879da3;max-width:100%}button{background:#0d5169;color:white;cursor:pointer}code{overflow-wrap:anywhere}p{max-width:75ch}small{color:#4e656e}</style><header><nav><strong>Blue Jetty / Buoy</strong><a href="/signal">Signal</a><a href="/advisories">Advisories</a><a href="/">Scanner</a></nav></header><main><h1>${escape(title)}</h1>${body}</main></html>`,
    {
      headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        "referrer-policy": "no-referrer",
        "content-security-policy":
          "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
      },
    },
  );
const detail = (a) =>
  `<article><small>${escape(a.priority)} · revision ${a.revision} · ${escape(a.status)}</small><h3><a href="/advisories/${escape(a.id)}">${escape(a.title)}</a></h3><p>${escape(a.confidence)}</p><p>${escape(a.action)}</p><a href="${escape(a.source)}">Primary source</a></article>`;
const json = (value, status = 200) =>
  Response.json(value, { status, headers: { "cache-control": "no-store" } });
export async function localSignal(db, root) {
  await initializeSignal(db);
  const filename = join(root, "signal-editor.key");
  try {
    writeFileSync(filename, randomBytes(32).toString("base64url"), {
      mode: 0o600,
      flag: "wx",
    });
  } catch (e) {
    if (e.code !== "EEXIST") throw e;
  }
  const editor = readFileSync(filename);
  if (editor.length !== 43) throw Error("Invalid local editor credential.");
  const fixture = JSON.parse(
    readFileSync(new URL("../examples/etag/inventory.json", import.meta.url)),
  );
  return {
    scoreRepository,
    async route(req, path) {
      const token = /^Bearer ([A-Za-z0-9_-]{43})$/.exec(
        req.headers.get("authorization") ?? "",
      )?.[1];
      if (path === "/v1/signal/catalog" && req.method === "POST") {
        if (!token || !timingSafeEqual(Buffer.from(token), editor))
          return json({ error: "Editor credential required." }, 403);
        return json(
          await publish(
            db,
            await req.json().catch(() => {
              throw new RequestError(400, "Expected JSON.");
            }),
          ),
        );
      }
      if (path.startsWith("/v1/signal/")) {
        const user = await identity(db, token);
        if (!user)
          return json({ error: "Workspace credential required." }, 401);
        if (path === "/v1/signal/events" && req.method === "GET")
          return json(
            (
              await db.query(
                "SELECT id,repository,report,details,created_at,acknowledged_at,review FROM signal_events WHERE workspace=$1 ORDER BY id DESC",
                [user.workspace],
              )
            ).rows,
          );
        const decision = /^\/v1\/signal\/events\/(\d{1,18})\/review$/.exec(
          path,
        );
        if (decision && req.method === "POST") {
          if (user.scope !== "admin")
            return json({ error: "Workspace admin credential required." }, 403);
          const body = await req.json().catch(() => null);
          if (
            !["investigating", "accepted", "dismissed"].includes(
              body?.status,
            ) ||
            typeof body.reason !== "string" ||
            !body.reason.trim() ||
            body.reason.length > 1200
          )
            return json(
              {
                error:
                  "Select a decision and enter a reason (1–1200 characters).",
              },
              422,
            );
          const review = { status: body.status, reason: body.reason.trim() };
          const result = await db.query(
            "UPDATE signal_events SET review=$3,acknowledged_at=coalesce(acknowledged_at,now()) WHERE id=$1 AND workspace=$2 AND (review IS NULL OR review=$3::jsonb) RETURNING review",
            [decision[1], user.workspace, JSON.stringify(review)],
          );
          if (!result.rows.length) {
            const own = (
              await db.query(
                "SELECT 1 FROM signal_events WHERE id=$1 AND workspace=$2",
                [decision[1], user.workspace],
              )
            ).rows.length;
            return json(
              {
                error: own
                  ? "A decision has already been recorded."
                  : "Unknown event.",
              },
              own ? 409 : 404,
            );
          }
          return json(result.rows[0]);
        }
        const ack = /^\/v1\/signal\/events\/(\d{1,18})\/acknowledge$/.exec(
          path,
        );
        if (ack && req.method === "POST") {
          if (user.scope !== "admin")
            return json(
              { error: "Use the workspace admin key to acknowledge." },
              403,
            );
          const result = await db.query(
            "UPDATE signal_events SET acknowledged_at=coalesce(acknowledged_at,now()) WHERE id=$1 AND workspace=$2 RETURNING acknowledged_at",
            [ack[1], user.workspace],
          );
          return result.rows.length
            ? json(result.rows[0])
            : json({ error: "Unknown event." }, 404);
        }
        return json({ error: "Unknown Signal route." }, 404);
      }
      if (req.method !== "GET") return null;
      if (path === "/signal-ui.js")
        return new Response(
          readFileSync(new URL("../web/signal-ui.js", import.meta.url)),
          { headers: { "content-type": "text/javascript" } },
        );
      if (
        ![
          "/signal",
          "/advisories",
          "/advisories.json",
          "/advisories/rss.xml",
        ].includes(path) &&
        !path.startsWith("/advisories/")
      )
        return null;
      const rows = await currentCatalog(db),
        entries = rows.map((r) => r.entry);
      if (path === "/advisories.json")
        return json({ schemaVersion: 1, advisories: rows });
      if (path === "/advisories/rss.xml") {
        const origin = new URL(req.url).origin;
        const revisions = (
          await db.query(
            "SELECT entry,reviewed_at FROM signal_catalog ORDER BY reviewed_at DESC,id,revision DESC",
          )
        ).rows;
        return new Response(
          `<?xml version="1.0"?><rss version="2.0"><channel><title>Buoy advisory revisions</title><link>${escape(origin)}/advisories</link><description>Reviewed cryptographic guidance</description>${revisions.map(({ entry: a, reviewed_at }) => `<item><guid isPermaLink="false">${a.id}-${a.revision}</guid><title>${escape(a.title)} (${a.status})</title><link>${escape(origin)}/advisories/${a.id}</link><pubDate>${new Date(reviewed_at).toUTCString()}</pubDate><description>${escape(a.action)}</description></item>`).join("")}</channel></rss>`,
          { headers: { "content-type": "application/rss+xml" } },
        );
      }
      if (path === "/advisories")
        return page(
          "Cryptographic advisories",
          '<section><a href="/advisories.json">JSON catalog</a><a href="/advisories/rss.xml">RSS feed</a></section>' +
            entries.map(detail).join(""),
        );
      if (path.startsWith("/advisories/")) {
        const history = (
          await db.query(
            "SELECT entry FROM signal_catalog WHERE id=$1 ORDER BY revision DESC",
            [path.slice(12)],
          )
        ).rows;
        return history.length
          ? page(
              history[0].entry.title,
              history.map((r) => detail(r.entry)).join(""),
            )
          : json({ error: "Unknown advisory." }, 404);
      }
      const matches = matchAdvisories(
        fixture,
        entries.filter((a) => a.status !== "withdrawn"),
      );
      return page(
        "See which crypto guidance applies to your code.",
        `<p>Buoy Signal checks reviewed advisories against your last saved inventory. A new advisory can reach your workspace even when your repository hasn’t changed.</p><h2>Example from jshttp/etag</h2><p>Buoy found a SHA-1 digest at <a href="https://github.com/jshttp/etag/blob/9b1e3e41df31cda4080833c187120b91a7ce8327/index.js#L46">index.js:46</a>. The package uses it to generate an HTTP entity tag. Check what depends on that tag before deciding whether to migrate.</p><small>Pinned public inventory · 10 files analyzed · 3 unsupported · 6 excluded</small>${matches.map(detail).join("")}<h2>Workspace inbox</h2><p>Use a local workspace read key to view evidence, or an admin key to acknowledge it. Your key stays in this tab’s memory.</p><form id="open"><label>Workspace key <input id="key" type="password" required autocomplete="off"></label> <button>Open inbox</button></form><div aria-live="polite" id="events"></div><script src="/signal-ui.js"></script>`,
      );
    },
  };
}
