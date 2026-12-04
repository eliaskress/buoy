import { dashboardTemplate } from "./dashboard-template.mjs";
import { browserBundle } from "./browser-build.mjs";
import { resolve, basename, join } from "node:path";
import { mkdirSync, writeFileSync, renameSync, readFileSync } from "node:fs";
import { createHash, randomUUID } from "node:crypto";
import { database, record } from "./store.mjs";
import { scan, diff } from "./inventory.mjs";
import { assess } from "./exports.mjs";

export function html(report, context) {
  const page = dashboardTemplate();
  const inline = (data) => JSON.stringify(data).replaceAll("<", "\\u003c");
  return page
    .replace(
      "<!-- browser-scanner -->",
      '<script src="buoy-browser.js"></script>',
    )
    .replace('id="initial">null', () => 'id="initial">' + inline(report))
    .replace(
      'id="context">null',
      () => 'id="context">' + inline(context ?? null),
    );
}
function atomic(path, data) {
  const temp = path + "." + randomUUID() + ".tmp";
  writeFileSync(temp, data, { mode: 0o600, flag: "wx" });
  renameSync(temp, path);
}
export async function monitor(root, output, once = false, interval = 30000) {
  const path = resolve(root),
    dir = resolve(output);
  if (!Number.isFinite(interval) || interval < 1000)
    throw Error("Minimum interval is one second.");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  atomic(join(dir, "buoy-browser.js"), browserBundle());
  const db = await database(join(dir, "history"));
  const workspace = "00000000-0000-4000-8000-000000000001";
  await db.query(
    "INSERT INTO workspaces VALUES ($1,$2) ON CONFLICT DO NOTHING",
    [workspace, "Local monitor"],
  );
  const repo = createHash("sha256").update(path).digest("hex");
  async function refresh() {
    const report = scan(path);
    if (report.coverage.skipped.length)
      throw Error(
        "Incomplete scan: " +
          report.coverage.skipped.length +
          " source files skipped.",
      );
    const checksum = createHash("sha256")
      .update(JSON.stringify(report))
      .digest("hex");
    const recent = (
      await db.query(
        "SELECT inventory,inventory=$2::jsonb AS same FROM reports WHERE workspace=$1 AND repository=$3 ORDER BY recorded_at DESC,id LIMIT 2",
        [workspace, JSON.stringify(report), repo],
      )
    ).rows;
    const same = recent[0]?.same;
    const baseline = same ? recent[1]?.inventory : recent[0]?.inventory;
    const changes = baseline ? diff(baseline, report) : null;
    if (!same) await record(db, workspace, repo, randomUUID(), report);
    const history = (
      await db.query(
        "SELECT recorded_at, jsonb_array_length(inventory->'findings') AS observations FROM reports WHERE workspace=$1 AND repository=$2 ORDER BY recorded_at DESC LIMIT 30",
        [workspace, repo],
      )
    ).rows;
    const context = {
      repository: basename(path),
      observed: new Date().toISOString(),
      history,
      changes,
      reviews: assess(report),
      checksum,
    };
    atomic(join(dir, "inventory.json"), JSON.stringify(report, null, 2));
    atomic(join(dir, "index.html"), html(report, context));
    return context;
  }
  try {
    await refresh();
    console.log("Dashboard: " + join(dir, "index.html"));
    if (once) return;
    let stopped = false,
      wake;
    function stop() {
      stopped = true;
      wake?.();
    }
    process.once("SIGTERM", stop);
    process.once("SIGINT", stop);
    try {
      while (!stopped) {
        await new Promise((resolveWait) => {
          const timer = setTimeout(resolveWait, interval);
          wake = () => {
            clearTimeout(timer);
            resolveWait();
          };
        });
        if (!stopped)
          try {
            await refresh();
          } catch (e) {
            console.error("Last complete scan retained.", e.message);
          }
      }
    } finally {
      process.off("SIGTERM", stop);
      process.off("SIGINT", stop);
    }
  } finally {
    await db.close();
  }
}
