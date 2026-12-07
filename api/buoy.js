import {registerEndpoint,checkDueEndpoint} from "../hosted/endpoints.mjs";
import {deliverSignal} from "../hosted/signal-delivery.mjs";
import { reviewBaselines, reviewSignal } from "../hosted/advisories.mjs";
import { preview, approve, lockWorkspace, checkPending } from "../hosted/repository-approval.mjs";
import { createHash, timingSafeEqual } from "node:crypto";
import { cloudPlan } from "../src/cloud-pricing.mjs";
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
      returnUrl: env.BUOY_STRIPE_MODE === "live" ? "https://bluejetty.ai/buoy/workspace.html" : origin.href,
    },
    send,
  );
  const trialsEnabled = env.BUOY_TRIALS_ENABLED === "1";
  async function access(workspace) {
    const subscription = payments && await payments.status(db, workspace);
    if (subscription?.active) {
      if (trialsEnabled) await db.query(
        "UPDATE monitoring_trials SET expires_at=now() WHERE workspace=$1 AND expires_at>now()",
        [workspace],
      );
      return { active: true, plan: "paid" };
    }
    if (!trialsEnabled) return { active: false, plan: "inactive" };
    const trial = (await db.query(
      "SELECT expires_at, expires_at > now() AS active FROM monitoring_trials WHERE workspace=$1",
      [workspace],
    )).rows[0];
    if (trial) return { active: trial.active, plan: trial.active ? "trial" : "expired", expiresAt: trial.expires_at };
    // Opening checkout alone does not consume a trial.
    return { active: false, plan: subscription?.previouslySubscribed ? "inactive" : "eligible" };
  }
  const active = async (workspace) => (await access(workspace)).active;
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
    if(env.BUOY_ENDPOINT_PILOT==="1") await checkDueEndpoint(db,active,(env.BUOY_ENDPOINT_HOSTS??"").split(","));
    await markOverdue(db);
    if (env.BUOY_SIGNAL_ENABLED === "1") await reviewSignal(db);
    else await reviewBaselines(db);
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
    if (env.BUOY_SIGNAL_ENABLED === "1") {
      await db.query(`DELETE FROM monitor_advisory_events e WHERE e.created < now()-$1::int * interval '1 day'
        AND EXISTS (SELECT 1 FROM monitor_advisory_events newer WHERE newer.monitor=e.monitor AND newer.advisory=e.advisory AND newer.id>e.id)`,[days]);
    }
    await db.query(
      "DELETE FROM monitor_coverage WHERE greatest(scanned,deployed,alerted) < now()-$1::int * interval '1 day' AND (scanned IS NOT NULL OR alerted IS NOT NULL)",
      [days],
    );
    const digests = env.BUOY_SIGNAL_ENABLED === "1"
      ? await deliverSignal(db,active,send,env) : {processed:0,failed:0};
    const rows = (
      await db.query(
        "SELECT m.workspace,m.recipient,q.* FROM monitor_mail q JOIN monitors m ON m.id=q.monitor WHERE q.sent IS NULL AND q.retry_after<=now() AND q.event NOT LIKE 'advisory/signal/%' ORDER BY q.created,q.id LIMIT 25",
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
              subject: row.event.startsWith("deployment/")
                ? "Buoy: production commit shipped without a successful scan"
                : row.event.startsWith("advisory/") ? "Buoy: new cryptographic guidance matches your inventory" : "Buoy repository monitoring",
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
      { processed: rows.length - failed + digests.processed, failed:failed + digests.failed },
      failed || digests.failed ? 503 : 200,
    );
  }
  let user;
  if (env.VERCEL_ENV === "production" || env.BUOY_STRIPE_MODE === "live") {
    const authorization = req.headers.get("authorization") || "";
    if (!/^Buoy [A-Za-z0-9_-]{1,1024}\.[A-Za-z0-9_-]{43}$/.test(authorization))
      return reply({ error: "Sign in to Blue Jetty to open your Buoy workspace." }, 401);
    const verified = await send("https://bluejetty.ai/buoy/v1/identity/verify", {
      method: "POST", headers: { authorization }, redirect: "error",
      cache: "no-store", signal: AbortSignal.timeout(6000),
    });
    if (!verified.ok) return reply({}, verified.status === 401 ? 401 : 503);
    const principal = await verified.json();
    if (!principal.sub || typeof principal.sub !== "string" || principal.path !== path || principal.method !== req.method)
      return reply({}, 403);
    // Use a separate namespace from pilot workspaces and never trust a caller-supplied workspace ID.
    const id = createHash("sha256").update("bluejetty-buoy-user-v1\0" + principal.sub).digest("hex").slice(0, 32);
    const workspace = [id.slice(0,8),id.slice(8,12),id.slice(12,16),id.slice(16,20),id.slice(20)].join("-");
    await db.query("INSERT INTO workspaces(id,name) VALUES ($1,'Blue Jetty account') ON CONFLICT(id) DO NOTHING", [workspace]);
    user = { scope: "admin", workspace };
  } else {
    user = await identity(db, key);
  }
  if (user?.scope !== "admin")
    return reply({ error: "Workspace administrator key required." }, 403);
  const expansion = ["test", "live"].includes(env.BUOY_STRIPE_MODE) &&
    Boolean(payments && env.BUOY_STRIPE_EXTRA_PRICE?.startsWith("price_"));
  if (["/v1/monitor/quote", "/v1/monitor/approve"].includes(path) && req.method === "POST") {
    if (!expansion || (await access(user.workspace)).plan !== "paid") return reply({error:"Paid workspace with repository billing required."}, 403);
    const body = await req.json();
    return path.endsWith("/quote")
      ? reply(await preview(db,user.workspace,body,payments,env.BUOY_STRIPE_EXTRA_PRICE))
      : reply(await approve(db,user.workspace,body.id,payments,env.BUOY_STRIPE_EXTRA_PRICE),201);
  }
  if (path === "/v1/monitor" && req.method === "POST") {
    const data = await req.json();
    if (["endpoint-register","endpoint-list","endpoint-delete"].includes(data?.operation)){
      if(env.BUOY_ENDPOINT_PILOT!=="1")return reply({},404);
      if(!(await active(user.workspace)))throw new RequestError(402,"Monitoring subscription required.");
      if(data.operation==="endpoint-register")return reply(await registerEndpoint(db,user.workspace,data.hostname,(env.BUOY_ENDPOINT_HOSTS??"").split(","),Number(env.BUOY_ENDPOINT_LIMIT)),201);
      if(data.operation==="endpoint-list")return reply((await db.query("SELECT id,hostname,state,checked,observation FROM signal_endpoints WHERE workspace=$1 ORDER BY hostname",[user.workspace])).rows);
      if(typeof data.id!=="string" || !/^[a-f0-9-]{36}$/.test(data.id))throw new RequestError(422,"Invalid endpoint ID.");
      const result=await db.query("DELETE FROM signal_endpoints WHERE workspace=$1 AND id=$2 RETURNING id",[user.workspace,data.id]);return reply({},result.rows.length?200:404);
    }
    if (["signal-inbox","signal-review"].includes(data?.operation)) {
      if(env.BUOY_SIGNAL_ENABLED !== "1") return reply({},404);
      if(!(await active(user.workspace))) throw new RequestError(402,"Monitoring subscription required.");
      if(data.operation === "signal-inbox") {
        const before=String(data.before ?? "9223372036854775807");
        if(!/^[1-9][0-9]{0,18}$/.test(before) || BigInt(before)>9223372036854775807n) throw new RequestError(422,"Invalid cursor.");
        const {rows}=await db.query(`SELECT e.id,m.repo,e.details,e.created,e.review FROM monitor_advisory_events e JOIN monitors m ON m.id=e.monitor WHERE m.workspace=$1 AND e.id<$2 ORDER BY e.id DESC LIMIT 50`,[user.workspace,before]);
        return reply(rows);
      }
      if(!/^[1-9][0-9]{0,17}$/.test(String(data.id)) || !["investigating","accepted","dismissed"].includes(data.status) || typeof data.reason!=="string" || !data.reason.trim() || data.reason.length>1200) throw new RequestError(422,"Supply a decision and a reason.");
      const decision=JSON.stringify({status:data.status,reason:data.reason.trim()});
      const {rows}=await db.query(`UPDATE monitor_advisory_events e SET review=$3 FROM monitors m WHERE m.id=e.monitor AND m.workspace=$1 AND e.id=$2 AND (e.review IS NULL OR e.review=$3::jsonb) RETURNING e.review`,[user.workspace,data.id,decision]);
      return rows.length ? reply(rows[0]) : reply({error:"Event unavailable or already reviewed."},404);
    }
    if (data?.operation === "advisory-preference") {
      const { id, advisoryAlerts } = data;
    if (typeof advisoryAlerts !== "boolean" || typeof id !== "string" || !/^[a-f0-9-]{36}$/.test(id))
      throw new RequestError(422, "A monitor ID and advisory alert preference are required.");
    if (advisoryAlerts && !(await active(user.workspace))) throw new RequestError(402,"Monitoring subscription required.");
    await db.transaction(async tx => {
      const owned = await tx.query("SELECT id FROM monitors WHERE workspace=$1 AND id=$2 FOR UPDATE",[user.workspace,id]);
      if (!owned.rows.length) throw new RequestError(404,"Repository not enrolled.");
      if (advisoryAlerts) await tx.query("INSERT INTO monitor_advisory_settings(monitor) VALUES($1) ON CONFLICT DO NOTHING",[id]);
      else {
        await tx.query("DELETE FROM monitor_advisory_settings WHERE monitor=$1",[id]);
        await tx.query("DELETE FROM monitor_mail WHERE monitor=$1 AND sent IS NULL AND event LIKE 'advisory/%'",[id]);
      }
    });
    return reply({advisoryAlerts});
  }
    const entitlement = await access(user.workspace);
    if (!entitlement.active)
      return reply({ error: "Active subscription required." }, 402);
    const { repository, recipient } = data;
    return reply(
      await enroll(
        db,
        user.workspace,
        repository,
        recipient,
        entitlement.plan === "trial" || expansion ? cloudPlan.includedRepositories : Number(env.BUOY_REPOSITORY_LIMIT),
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
          `SELECT m.id,m.repo,m.state,m.successful,m.due,
           split_part(r.revision,'@',1) AS baseline_revision,
           nullif(split_part(r.revision,'@',2),'') AS baseline_scanner_version,
           r.inventory->'coverage'->'analyzed' AS baseline_analyzed,
           r.inventory->'coverage'->'dependencies' AS baseline_dependencies,
           EXISTS(SELECT 1 FROM monitor_advisory_settings s WHERE s.monitor=m.id) AS advisory_alerts,
           (SELECT count(*)::int FROM monitor_coverage c WHERE c.monitor=m.id AND c.deployed IS NOT NULL AND c.scanned IS NULL) AS deployments_without_scan,
           (SELECT revision FROM monitor_coverage c WHERE c.monitor=m.id AND c.deployed IS NOT NULL AND c.scanned IS NULL ORDER BY deployed DESC LIMIT 1) AS latest_unscanned_revision
           FROM monitors m
           LEFT JOIN reports r ON r.id=m.baseline AND r.workspace=m.workspace AND r.repository=m.repo
           WHERE m.workspace=$1`,
          [user.workspace],
        )
      ).rows,
    );
  if (path === "/v1/monitor" && req.method === "DELETE") {
    const { id } = await req.json();
    await db.transaction(async (tx) => {
      if (expansion) { await lockWorkspace(tx,user.workspace); await checkPending(tx,user.workspace); }
      const row = (
        await tx.query(
          "DELETE FROM monitors WHERE workspace=$1 AND id=$2 RETURNING repo",
          [user.workspace, id],
        )
      ).rows[0];
      if (row && expansion) {
        const { rows: [counts] } = await tx.query("SELECT count(*)::int AS n FROM monitors WHERE workspace=$1", [user.workspace]);
        if (counts.n >= cloudPlan.includedRepositories)
          await payments.reduceRepositoryQuantity(tx, user.workspace, env.BUOY_STRIPE_EXTRA_PRICE, counts.n - cloudPlan.includedRepositories, id);
      }
      if (row)
        await tx.query(
          "DELETE FROM reports WHERE workspace=$1 AND repository=$2",
          [user.workspace, row.repo],
        );
    });
    return reply({ disconnected: true });
  }
  if (path === "/v1/billing/status" && req.method === "GET")
    return reply({ ...(await access(user.workspace)), signalAvailable:env.BUOY_SIGNAL_ENABLED==="1", checkoutAvailable: Boolean(payments), expansionAvailable: expansion });
  if (path === "/v1/billing/trial" && req.method === "POST") {
    if (!trialsEnabled) return reply({ error: "Trial enrollment unavailable." }, 503);
    const current = await access(user.workspace);
    if (current.plan === "eligible") {
      await db.query("INSERT INTO monitoring_trials(workspace) VALUES($1) ON CONFLICT DO NOTHING", [user.workspace]);
    } else if (current.plan !== "trial") {
      return reply({ error: "This workspace is ineligible for a new trial." }, 409);
    }
    return reply(await access(user.workspace));
  }
  if (path.startsWith("/v1/billing/") && !payments)
    return reply({ error: "Billing unconfigured." }, 503);
  if (
    ["/v1/billing/checkout", "/v1/billing/portal"].includes(path) &&
    req.method === "POST"
  ) {
    const portal = path.endsWith("portal");
    if (!portal && (await payments.status(db, user.workspace)).active)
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
