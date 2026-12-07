import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { catalogHistory, matchAdvisories } from "./advisories.mjs";
import { RequestError } from "./store.mjs";

export async function initializeSignal(db) {
  await db.exec(`
    CREATE TABLE IF NOT EXISTS signal_catalog (
      id text, revision integer, entry jsonb NOT NULL, reviewed_at timestamptz DEFAULT now(),
      PRIMARY KEY(id,revision));
    CREATE TABLE IF NOT EXISTS signal_events (
      id bigserial PRIMARY KEY, workspace uuid REFERENCES workspaces, repository text NOT NULL,
      advisory text NOT NULL, fingerprint text NOT NULL, active boolean NOT NULL,
      report uuid REFERENCES reports, details jsonb NOT NULL, created_at timestamptz DEFAULT now(),
      acknowledged_at timestamptz);
    ALTER TABLE signal_events ADD COLUMN IF NOT EXISTS review jsonb;
    CREATE INDEX IF NOT EXISTS signal_event_lookup ON signal_events(workspace,repository,advisory,id DESC);
  `);
  for (const entry of catalogHistory) {
    const previous = catalogHistory.find(item => item.id === entry.id && item.revision === entry.revision - 1);
    const knownPrevious = previous && { ...previous, status: "published", ruleVersion: 1 };
    await publish(db, { ...entry, status: "published", ruleVersion: 1 }, { knownPrevious });
  }
}

export async function currentCatalog(db) {
  return (
    await db.query(
      "SELECT DISTINCT ON(id) entry, reviewed_at FROM signal_catalog ORDER BY id,revision DESC",
    )
  ).rows;
}

function validate(input) {
  const validText = (v) =>
    typeof v === "string" && v.trim().length > 0 && v.length <= 2000;
  const validList = (v) =>
    Array.isArray(v) && v.length > 0 && v.length <= 100 && v.every(validText);
  let source;
  try {
    source = new URL(input?.source);
  } catch {}
  if (
    !source ||
    source.protocol !== "https:" ||
    source.username ||
    source.password ||
    !/^[a-z][a-z0-9-]{0,79}$/.test(input.id) ||
    typeof input.id !== "string" ||
    !["title", "priority", "confidence", "action"].every((k) =>
      validText(input[k]),
    ) ||
    ![input.revision, input.ruleVersion].every(
      (n) => Number.isSafeInteger(n) && n > 0 && n <= 2147483647,
    ) ||
    !["published", "withdrawn"].includes(input.status) ||
    ![input.algorithms, input.purposes].every(validList)
  )
    throw new RequestError(
      422,
      "Invalid advisory. Include a source, review guidance, status, criteria and versions.",
    );
  return Object.fromEntries(
    [
      "id",
      "revision",
      "ruleVersion",
      "status",
      "title",
      "algorithms",
      "purposes",
      "priority",
      "confidence",
      "action",
      "source",
    ].map((k) => [k, input[k]]),
  );
}

export function advisoryTransition(report, entry, prior) {
  const locations =
    entry.status === "withdrawn"
      ? []
      : (matchAdvisories(report.inventory, [entry])[0]?.locations ?? []);
  const active = locations.length > 0;
  if (!active && !prior?.active) return;
  const evidence = locations
    .map((l) =>
      JSON.stringify([l.file, l.library, l.method, l.purpose, l.algorithm, ...(l.dependency ? [l.dependency] : [])]),
    )
    .sort();
  const fingerprint = createHash("sha256")
    .update(
      JSON.stringify([
        entry.status,
        entry.ruleVersion,
        entry.title,
        entry.priority,
        entry.action,
        entry.confidence,
        entry.source,
        evidence,
      ]),
    )
    .digest("hex");
  if (prior?.fingerprint === fingerprint) return;
  const kind = active
    ? prior?.active
      ? "updated"
      : "matched"
    : entry.status === "withdrawn"
      ? "withdrawn"
      : "no-longer-observed";
  const details = {
    kind,
    advisory: entry,
    commit: report.revision,
    coverage: report.inventory.coverage,
    locations,
    priorLocations: active ? [] : prior.details.locations,
  };
  return {fingerprint,active,details};
}

async function assessSnapshot(tx, report, entry) {
  const prior = (
    await tx.query(
      "SELECT active,fingerprint,details FROM signal_events WHERE workspace=$1 AND repository=$2 AND advisory=$3 ORDER BY id DESC LIMIT 1",
      [report.workspace, report.repository, entry.id],
    )
  ).rows[0];
  const change = advisoryTransition(report, entry, prior);
  if (!change) return;
  const {fingerprint, active, details} = change;
  await tx.query(
    "INSERT INTO signal_events(workspace,repository,advisory,fingerprint,active,report,details) VALUES($1,$2,$3,$4,$5,$6,$7)",
    [
      report.workspace,
      report.repository,
      entry.id,
      fingerprint,
      active,
      report.id,
      JSON.stringify(details),
    ],
  );
}

export async function publish(db, input, seed = null) {
  const entry = validate(input);
  return db.transaction(async (tx) => {
    await tx.exec("LOCK TABLE signal_catalog IN EXCLUSIVE MODE");
    const latest = (
      await tx.query(
        "SELECT entry FROM signal_catalog WHERE id=$1 ORDER BY revision DESC LIMIT 1",
        [entry.id],
      )
    ).rows[0]?.entry;
    if (latest && isDeepStrictEqual(latest, entry)) return { changed: false };
    // Apply bundled revisions only when the workspace still uses the bundled predecessor.
    if (seed && !isDeepStrictEqual(latest, seed.knownPrevious)) return { changed: false };
    if (
      entry.revision !== (latest?.revision ?? 0) + 1 ||
      (!latest && entry.status === "withdrawn")
    )
      throw new RequestError(409, "Publish the next consecutive revision.");
    await tx.query(
      "INSERT INTO signal_catalog(id,revision,entry) VALUES($1,$2,$3)",
      [entry.id, entry.revision, JSON.stringify(entry)],
    );
    const reports = (
      await tx.query(
        "SELECT DISTINCT ON(workspace,repository) * FROM reports ORDER BY workspace,repository,recorded_at DESC,id",
      )
    ).rows;
    for (const report of reports) await assessSnapshot(tx, report, entry);
    return { changed: true, snapshotsReviewed: reports.length };
  });
}

export async function scoreRepository(tx, workspace, repository) {
  const report = (
    await tx.query(
      "SELECT * FROM reports WHERE workspace=$1 AND repository=$2 ORDER BY recorded_at DESC,id LIMIT 1",
      [workspace, repository],
    )
  ).rows[0];
  for (const { entry } of await currentCatalog(tx))
    await assessSnapshot(tx, report, entry);
}
