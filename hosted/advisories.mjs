import { advisoryTransition } from "../src/signal.mjs";
import { randomUUID } from "node:crypto";
import { catalog, catalogVersion, matchAdvisories } from "../src/advisories.mjs";

const site = f => f.file + ":" + f.line + " · " + f.method +
  (f.dependency ? " · " + f.dependency.name + "@" + f.dependency.version : "");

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
        const details = advisory.locations.slice(0, 10).map(site);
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

// The deployment's reviewed catalog is versioned in Git. One transaction commits
// each batch of decisions, queue entries and cursors together.
export async function reviewSignal(db, entries = catalog) {
  const version = catalogVersion(entries);
  return db.transaction(async tx => {
    const {rows} = await tx.query(
      `SELECT m.id,m.repo,m.baseline,r.revision,r.inventory,s.matches,s.signal_catalog
       FROM monitor_advisory_settings s JOIN monitors m ON m.id=s.monitor
       JOIN reports r ON r.id=m.baseline
       WHERE s.signal_catalog IS DISTINCT FROM $1 OR s.signal_baseline IS DISTINCT FROM m.baseline
       ORDER BY m.id LIMIT 10 FOR UPDATE OF s SKIP LOCKED`,[version]);
    for (const row of rows) {
      const history = (await tx.query(
        "SELECT DISTINCT ON(advisory) advisory,active,fingerprint,details FROM monitor_advisory_events WHERE monitor=$1 ORDER BY advisory,id DESC",[row.id])).rows;
      const previous = new Map(history.map(r=>[r.advisory,r]));
      for(const item of entries) {
        const entry = {status:"published",ruleVersion:1,...item};
        const change = advisoryTransition(row,entry,previous.get(entry.id));
        if(!change) continue;
        const {details,active,fingerprint}=change;
        const {rows:[event]}=await tx.query(
          "INSERT INTO monitor_advisory_events(monitor,advisory,fingerprint,active,baseline,details) VALUES($1,$2,$3,$4,$5,$6) RETURNING id",
          [row.id,entry.id,fingerprint,active,row.baseline,JSON.stringify(details)]);
        if(row.signal_catalog===null && row.matches.includes(entry.id+"/"+entry.revision)) continue;
        const sites=[...details.locations,...details.priorLocations].slice(0,10);
        const body=[row.repo+" · "+row.revision,entry.title+" · "+details.kind,entry.priority,entry.confidence,...sites.map(site),entry.action,entry.source].join("\n");
        await tx.query("INSERT INTO monitor_mail(id,monitor,event,body) VALUES($1,$2,$3,$4)",[randomUUID(),row.id,"advisory/signal/"+event.id,body]);
      }
      // Keep the legacy cursor current so disabling Signal cannot replay its alerts.
      const keys = matchAdvisories(row.inventory,entries).map(entry=>entry.id+"/"+entry.revision);
      await tx.query("UPDATE monitor_advisory_settings SET signal_baseline=$2,signal_catalog=$3,baseline=$2,catalog=$3,matches=$4::jsonb WHERE monitor=$1",[row.id,row.baseline,version,JSON.stringify(keys)]);
    }
    return rows.length;
  });
}
