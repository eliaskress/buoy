import { randomBytes, randomUUID, createHash } from "node:crypto";
import { record, RequestError } from "../src/store.mjs";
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
  if (
    !Number.isSafeInteger(run) ||
    run < 1 ||
    !Number.isSafeInteger(attempt) ||
    attempt < 1 ||
    attempt > 2147483647 ||
    !/^[a-f0-9]{40}$/.test(revision) ||
    typeof version !== "string" ||
    !/^\d+\.\d+\.\d+$/.test(version) ||
    !["success", "failed"].includes(status)
  )
    throw new RequestError(422, "Invalid scan metadata.");
  return db.transaction(async (tx) => {
    const row = (
      await tx.query("SELECT * FROM monitors WHERE digest=$1 FOR UPDATE", [
        digest,
      ])
    ).rows[0];
    if (!row) throw new RequestError(403, "Repository access denied.");
    if (
      run < Number(row.run) ||
      (run === Number(row.run) && attempt <= row.attempt)
    )
      return { replayed: true };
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
    const saved = await record(
      tx,
      row.workspace,
      row.repo,
      revision + "@" + version,
      data.inventory,
    );
    const fresh = data.inventory.findings;
    if (old) {
      const oldIds = new Set(old.findings.map((f) => f.id)),
        newIds = new Set(fresh.map((f) => f.id));
      const lines = [];
      for (const [kind, list] of [
        ["Added", fresh.filter((f) => !oldIds.has(f.id))],
        ["Removed", old.findings.filter((f) => !newIds.has(f.id))],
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
              f.purpose,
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
