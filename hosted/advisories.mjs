import { randomUUID } from "node:crypto";
import { catalog, catalogVersion, matchAdvisories } from "../src/advisories.mjs";

export async function reviewBaselines(db, entries = catalog) {
  const version = catalogVersion(entries);
  return db.transaction(async tx => {
    const { rows } = await tx.query(
      `SELECT m.id,m.repo,m.baseline,r.revision,r.inventory,s.matches
       FROM monitor_advisory_settings s JOIN monitors m ON m.id=s.monitor
       JOIN reports r ON r.id=m.baseline
       WHERE s.catalog IS DISTINCT FROM $1 OR s.baseline IS DISTINCT FROM m.baseline
       ORDER BY m.id LIMIT 10 FOR UPDATE OF s SKIP LOCKED`, [version]);
    for (const row of rows) {
      const matches = matchAdvisories(row.inventory, entries);
      const keys = matches.map(a => a.id + "/" + a.revision);
      for (const advisory of matches) {
        const key = advisory.id + "/" + advisory.revision;
        if (row.matches.includes(key)) continue;
        const details = advisory.locations.slice(0, 10).map(f => f.file + ":" + f.line + " · " + f.method);
        const body = [row.repo + " · " + row.revision, advisory.title, advisory.priority,
          advisory.confidence, ...details, advisory.action, advisory.source].join("\n");
        await tx.query(
          "INSERT INTO monitor_mail(id,monitor,event,body) VALUES($1,$2,$3,$4) ON CONFLICT(monitor,event) DO NOTHING",
          [randomUUID(), row.id, "advisory/" + key + "/" + row.baseline, body]);
      }
      await tx.query("UPDATE monitor_advisory_settings SET baseline=$2,catalog=$3,matches=$4::jsonb WHERE monitor=$1",
        [row.id,row.baseline,version,JSON.stringify(keys)]);
    }
    return rows.length;
  });
}
