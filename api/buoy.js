import { timingSafeEqual } from "node:crypto";
import { hostedDatabase } from "../hosted/db.mjs";
import { enroll, ingest, markOverdue, rotate } from "../hosted/monitor.mjs";
import { billing } from "../src/billing.mjs";
import { identity, RequestError } from "../src/store.mjs";

const reply = (data, status = 200) =>
  Response.json(data, {
    status,
    headers: { "cache-control": "private, no-store" },
  });
async function handle(req, db, env, send) {
  const path = new URL(req.url).pathname;
  const key =
    /^Bearer ([^ ]+)$/.exec(req.headers.get("authorization") || "")?.[1] || "";
  const origin = new URL(env.BUOY_PUBLIC_ORIGIN);
  if (origin.protocol !== "https:" || origin.origin !== env.BUOY_PUBLIC_ORIGIN)
    throw Error("Invalid public origin");
  const payments = billing(
    {
      mode: env.BUOY_STRIPE_MODE,
      key: env.BUOY_STRIPE_KEY,
      secret: env.BUOY_STRIPE_WEBHOOK_SECRET,
      price: env.BUOY_STRIPE_PRICE,
      returnUrl: origin.href,
    },
    send,
  );
  const active = async (workspace) =>
    payments && (await payments.status(db, workspace)).active;
  if (path === "/v1/billing/webhook" && req.method === "POST" && payments)
    return reply(
      await payments.webhook(
        db,
        await req.text(),
        req.headers.get("stripe-signature"),
      ),
    );
  if (path === "/v1/monitor/runs" && req.method === "POST")
    return reply(await ingest(db, key, await req.json(), active));
  if (path === "/v1/monitor/deliver" && req.method === "GET") {
    const supplied = Buffer.from(key),
      expected = Buffer.from(env.CRON_SECRET || "");
    if (
      !expected.length ||
      supplied.length !== expected.length ||
      !timingSafeEqual(supplied, expected)
    )
      return reply({}, 403);
    await markOverdue(db);
    const days = Number(env.BUOY_HISTORY_DAYS);
    if (!Number.isSafeInteger(days) || days < 1)
      throw new RequestError(503, "History retention unconfigured.");
    await db.query(
      "DELETE FROM monitor_mail WHERE sent IS NOT NULL AND created < now()-$1::int * interval '1 day'",
      [days],
    );
    await db.query(
      "DELETE FROM reports r WHERE r.recorded_at < now()-$1::int * interval '1 day' AND NOT EXISTS(SELECT 1 FROM monitors m WHERE m.baseline=r.id)",
      [days],
    );
    const rows = (
      await db.query(
        "SELECT m.workspace,m.recipient,q.* FROM monitor_mail q JOIN monitors m ON m.id=q.monitor WHERE q.sent IS NULL AND q.retry_after<=now() ORDER BY q.created,q.id LIMIT 25",
      )
    ).rows;
    let failed = 0;
    for (const row of rows) {
      try {
        if (await active(row.workspace)) {
          if (!env.RESEND_API_KEY || !env.BUOY_MAIL_FROM)
            throw Error("Mail unconfigured");
          const response = await send("https://api.resend.com/emails", {
            method: "POST",
            redirect: "error",
            signal: AbortSignal.timeout(8000),
            headers: {
              Authorization: "Bearer " + env.RESEND_API_KEY,
              "Content-Type": "application/json",
              "Idempotency-Key": row.id,
            },
            body: JSON.stringify({
              from: env.BUOY_MAIL_FROM,
              to: [row.recipient],
              subject: "Buoy repository monitoring",
              text: row.body,
            }),
          });
          if (!response.ok) throw Error("Mail delivery failed");
        } else if (!payments) throw Error("Billing unconfigured");
        await db.query("UPDATE monitor_mail SET sent=now() WHERE id=$1", [
          row.id,
        ]);
      } catch {
        failed++;
        await db.query(
          "UPDATE monitor_mail SET retry_after=now()+interval '15 minutes' WHERE id=$1 AND sent IS NULL",
          [row.id],
        );
      }
    }
    return reply(
      { processed: rows.length - failed, failed },
      failed ? 503 : 200,
    );
  }
  const user = await identity(db, key);
  if (user?.scope !== "admin")
    return reply({ error: "Workspace administrator key required." }, 403);
  if (path === "/v1/monitor" && req.method === "POST") {
    if (!(await active(user.workspace)))
      return reply({ error: "Active subscription required." }, 402);
    const { repository, recipient } = await req.json();
    return reply(
      await enroll(
        db,
        user.workspace,
        repository,
        recipient,
        Number(env.BUOY_REPOSITORY_LIMIT),
      ),
      201,
    );
  }
  if (path === "/v1/monitor/rotate" && req.method === "POST")
    return reply(await rotate(db, user.workspace, (await req.json()).id));
  if (path === "/v1/monitor" && req.method === "GET")
    return reply(
      (
        await db.query(
          "SELECT id,repo,state,successful,due FROM monitors WHERE workspace=$1",
          [user.workspace],
        )
      ).rows,
    );
  if (path === "/v1/monitor" && req.method === "DELETE") {
    const { id } = await req.json();
    await db.transaction(async (tx) => {
      const row = (
        await tx.query(
          "DELETE FROM monitors WHERE workspace=$1 AND id=$2 RETURNING repo",
          [user.workspace, id],
        )
      ).rows[0];
      if (row)
        await tx.query(
          "DELETE FROM reports WHERE workspace=$1 AND repository=$2",
          [user.workspace, row.repo],
        );
    });
    return reply({ disconnected: true });
  }
  if (path.startsWith("/v1/billing/") && !payments)
    return reply({ error: "Billing unconfigured." }, 503);
  if (path === "/v1/billing/status" && req.method === "GET")
    return reply(await payments.status(db, user.workspace));
  if (
    ["/v1/billing/checkout", "/v1/billing/portal"].includes(path) &&
    req.method === "POST"
  ) {
    const portal = path.endsWith("portal");
    if (!portal && (await active(user.workspace)))
      return reply({ error: "Subscription already active." }, 409);
    return reply({ url: await payments.session(db, user.workspace, portal) });
  }
  return reply({}, 404);
}
export async function dispatch(req, db, env, send = fetch) {
  try {
    return await handle(req, db, env, send);
  } catch (e) {
    return reply(
      { error: e instanceof RequestError ? e.message : "Request failed." },
      e instanceof RequestError
        ? e.status
        : e instanceof SyntaxError
          ? 400
          : 500,
    );
  }
}
export default { fetch: (req) => dispatch(req, hostedDatabase(), process.env) };
