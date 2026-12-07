import { randomBytes, randomUUID, createHash } from "node:crypto";
import { record, RequestError } from "../src/store.mjs";
import { diff } from "../src/inventory.mjs";
import groups from "../web/groups.cjs";
const hash = (s) => createHash("sha256").update(s).digest("hex");

export function validateEnrollment(repo, recipient) {
  if (
    typeof repo !== "string" || typeof recipient !== "string" ||
    !/^[\w.-]+\/[\w.-]+$/.test(repo) ||
    repo.length > 159 ||
    !/^[^\s@,;<>]+@[^\s@,;<>]+\.[^\s@,;<>]+$/.test(recipient) ||
    recipient.length > 254
  )
    throw new RequestError(422, "Invalid repository or recipient.");
}
export async function enroll(db, workspace, repo, recipient, limit) {
  validateEnrollment(repo, recipient);
  return db.transaction(tx => insertEnrollment(tx, workspace, repo, recipient, limit));
}
export async function insertEnrollment(tx, workspace, repo, recipient, limit) {
  const key = randomBytes(32).toString("base64url");
  const id = randomUUID();

    await tx.query("SELECT id FROM workspaces WHERE id=$1 FOR UPDATE", [
      workspace,
    ]);
    const count = (
      await tx.query(
        "SELECT count(*)::int AS n FROM monitors WHERE workspace=$1",
        [workspace],
      )
    ).rows[0].n;
    if (!Number.isSafeInteger(limit) || limit < 1)
      throw new RequestError(503, "Repository allowance unconfigured.");
    if (count >= limit)
      throw new RequestError(409, "Repository allowance reached.");
    const existing = (
      await tx.query("SELECT id FROM monitors WHERE workspace=$1 AND repo=$2", [
        workspace,
        repo,
      ])
    ).rows;
    if (existing.length)
      throw new RequestError(409, "Repository already connected.");
    await tx.query(
      "INSERT INTO monitors(id,workspace,repo,recipient,digest) VALUES($1,$2,$3,$4,$5)",
      [id, workspace, repo, recipient, hash(key)],
    );
  return { id, key };
}

async function enqueue(tx, id, event, body) {
  await tx.query(
    "INSERT INTO monitor_mail(id,monitor,event,body,created,sent) VALUES($1,$2,$3,$4,now(),null) ON CONFLICT(monitor,event) DO NOTHING",
    [randomUUID(), id, event, body],
  );
}

export async function ingest(db, key, data, entitlement) {
  if (!key || key.length !== 43)
    throw new RequestError(401, "Repository key required.");
  const digest = hash(key);
  const monitor = (
    await db.query("SELECT workspace,repo FROM monitors WHERE digest=$1", [
      digest,
    ])
  ).rows[0];
  if (!monitor || monitor.repo !== data?.repository)
    throw new RequestError(403, "Repository access denied.");
  if (!(await entitlement(monitor.workspace)))
    throw new RequestError(402, "Monitoring subscription required.");
  const { run, attempt, revision, version, status } = data;
  const deployment = data.kind === "deployment";
  if (typeof revision !== "string" || !/^[a-f0-9]{40}$/.test(revision))
    throw new RequestError(422, "Full commit SHA required.");
  if (deployment && (data.environment !== "production" || status !== "success"))
    throw new RequestError(422, "Successful production deployment required.");
  if ((!deployment && data.kind !== undefined && data.kind !== "scan") ||
      (!deployment && (
    !Number.isSafeInteger(run) ||
    run < 1 ||
    !Number.isSafeInteger(attempt) ||
    attempt < 1 ||
    attempt > 2147483647 ||
    typeof version !== "string" ||
    !/^\d+\.\d+\.\d+$/.test(version) ||
    !["success", "failed"].includes(status)
  )))
    throw new RequestError(422, "Invalid scan metadata.");
  return db.transaction(async (tx) => {
    const row = (
      await tx.query("SELECT * FROM monitors WHERE digest=$1 FOR UPDATE", [
        digest,
      ])
    ).rows[0];
    if (!row) throw new RequestError(403, "Repository access denied.");
    if (deployment) {
      const result = await tx.query(
        `INSERT INTO monitor_coverage(monitor,revision,deployed) VALUES($1,$2,now())
         ON CONFLICT(monitor,revision) DO UPDATE SET deployed=coalesce(monitor_coverage.deployed,excluded.deployed)
         RETURNING scanned IS NOT NULL AS covered`, [row.id,revision]);
      return { revision, covered: result.rows[0].covered };
    }
    const replay = run === Number(row.run) && attempt === row.attempt;
    const older = run < Number(row.run) || (run === Number(row.run) && attempt < row.attempt);
    if (replay || (older && status === "failed")) return { replayed: true };
    const event = run + "/" + attempt;
    const label = row.repo + " at " + revision + " · Buoy " + version;
    if (status === "failed") {
      await enqueue(
        tx,
        row.id,
        event,
        label +
          "\nScan failed. Check the workflow log. The previous complete inventory is retained.",
      );
      await tx.query(
        "UPDATE monitors SET run=$2,attempt=$3,state='failed' WHERE id=$1",
        [row.id, run, attempt],
      );
      return { state: "failed" };
    }
    const old =
      row.baseline &&
      (
        await tx.query("SELECT inventory FROM reports WHERE id=$1", [
          row.baseline,
        ])
      ).rows[0].inventory;
    const priorDepth = old?.coverage?.dependencies?.depth ?? 0;
    const depth = data.inventory?.coverage?.dependencies?.depth ?? 0;
    if (priorDepth && priorDepth !== depth)
      throw new RequestError(422, "Keep the monitored dependency scan depth consistent.");
    const saved = await record(
      tx,
      row.workspace,
      row.repo,
      revision + "@" + version,
      data.inventory,
    );
    await tx.query(
      `INSERT INTO monitor_coverage(monitor,revision,scanned) VALUES($1,$2,now())
       ON CONFLICT(monitor,revision) DO UPDATE SET scanned=excluded.scanned`, [row.id,revision]);
    await tx.query("DELETE FROM monitor_mail WHERE monitor=$1 AND event=$2 AND sent IS NULL",
      [row.id, "deployment/" + revision]);
    if (older) return { historical: true };
    if (old && priorDepth === depth) {
      const changes = diff(old, data.inventory);
      const lines = [];
      for (const [kind, list] of [
        ["Added", changes.added],
        ["Removed", changes.removed],
        ["Dependency updated", (changes.dependencyUpdates ?? []).map(change => change.after)],
      ]) {
        for (const f of list)
          lines.push(
            kind +
              " · " +
              groups.inventoryGroup(f) +
              " · " +
              f.file +
              ":" +
              f.line +
              " · " +
              f.method +
              " · " +
              f.purpose + (f.dependency ? " · " + f.dependency.name + "@" + f.dependency.version : ""),
          );
      }
      if (lines.length)
        await enqueue(
          tx,
          row.id,
          event,
          label +
            "\nReview the changed cryptographic evidence (" +
            lines.length +
            " observations).\n" +
            lines.slice(0, 25).join("\n"),
        );
    }
    await tx.query(
      "UPDATE monitors SET baseline=$2,run=$3,attempt=$4,state='healthy',successful=now(),due=now()+interval '30 hours' WHERE id=$1",
      [row.id, saved.id, run, attempt],
    );
    return { state: "healthy", baseline: !old };
  });
}

export async function markOverdue(db) {
  await db.transaction(async (tx) => {
    const pending = (await tx.query(
      `SELECT d.monitor,d.revision,m.repo FROM monitor_coverage d JOIN monitors m ON m.id=d.monitor
       WHERE d.deployed <= now()-interval '15 minutes' AND d.scanned IS NULL AND d.alerted IS NULL
       ORDER BY d.deployed LIMIT 100 FOR UPDATE OF d SKIP LOCKED`)).rows;
    for (const item of pending) {
      await enqueue(tx, item.monitor, "deployment/" + item.revision,
        item.repo + " deployed " + item.revision + " to production. Buoy had no successful scan for this commit after 15 minutes. Run the monitoring workflow on this exact commit.");
      await tx.query("UPDATE monitor_coverage SET alerted=now() WHERE monitor=$1 AND revision=$2",
        [item.monitor,item.revision]);
    }
    const rows = (
      await tx.query(
        "SELECT id,repo,due FROM monitors WHERE due<now() AND state<>'overdue' FOR UPDATE SKIP LOCKED LIMIT 100",
      )
    ).rows;
    for (const row of rows) {
      await enqueue(
        tx,
        row.id,
        "overdue/" + new Date(row.due).toISOString(),
        row.repo +
          " has missed its expected complete scan. Check the scheduled workflow.",
      );
      await tx.query("UPDATE monitors SET state='overdue' WHERE id=$1", [
        row.id,
      ]);
    }
  });
}

export async function rotate(db, workspace, id) {
  const key = randomBytes(32).toString("base64url");
  const result = await db.query(
    "UPDATE monitors SET digest=$3 WHERE workspace=$1 AND id=$2 RETURNING id",
    [workspace, id, hash(key)],
  );
  if (!result.rows.length)
    throw new RequestError(404, "Repository not enrolled.");
  return { id, key };
}
