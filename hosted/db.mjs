import postgres from "postgres";
import { initialize } from "../src/store.mjs";

let connection;
export function hostedDatabase() {
  if (!process.env.BUOY_DATABASE_URL) throw Error("Set BUOY_DATABASE_URL");
  if (!connection) {
    const sql = postgres(process.env.BUOY_DATABASE_URL, {
      ssl: "verify-full",
      max: 2,
      prepare: false,
      idle_timeout: 15,
      connect_timeout: 5,
    });
    const adapt = (client) => ({
      query: async (text, params = []) => ({
        rows: await client.unsafe(text, params),
      }),
      exec: (text) => client.unsafe(text).simple(),
      transaction: (fn) => client.begin((tx) => fn(adapt(tx))),
      close: () => sql.end(),
    });
    connection = adapt(sql);
  }
  return connection;
}

export async function migrate(db) {
  await initialize(db);
  await db.exec(`
    CREATE TABLE IF NOT EXISTS monitoring_trials (
      workspace uuid PRIMARY KEY REFERENCES workspaces,
      expires_at timestamptz NOT NULL DEFAULT (now() + interval '14 days')
    );
    CREATE TABLE IF NOT EXISTS repository_approvals (
      id uuid PRIMARY KEY, workspace uuid NOT NULL REFERENCES workspaces, repo text NOT NULL,
      recipient text NOT NULL, quote jsonb NOT NULL, state text NOT NULL DEFAULT 'quoted',
      invoice text UNIQUE, created timestamptz NOT NULL DEFAULT now()
    );
    CREATE UNIQUE INDEX IF NOT EXISTS repository_approval_pending ON repository_approvals(workspace) WHERE state='pending';
    CREATE TABLE IF NOT EXISTS monitors (
      id uuid PRIMARY KEY, workspace uuid NOT NULL REFERENCES workspaces,
      repo text NOT NULL, recipient text NOT NULL, digest text UNIQUE NOT NULL,
      run bigint NOT NULL DEFAULT 0, attempt integer NOT NULL DEFAULT 0,
      baseline uuid REFERENCES reports, successful timestamptz,
      due timestamptz NOT NULL DEFAULT now() + interval '30 hours',
      state text NOT NULL DEFAULT 'awaiting', UNIQUE(workspace,repo)
    );
    CREATE TABLE IF NOT EXISTS monitor_mail (
      id uuid PRIMARY KEY, monitor uuid NOT NULL REFERENCES monitors ON DELETE CASCADE,
      event text NOT NULL, body text NOT NULL, created timestamptz NOT NULL DEFAULT now(),
      sent timestamptz, UNIQUE(monitor,event)
    );
    CREATE TABLE IF NOT EXISTS monitor_coverage (
      monitor uuid NOT NULL REFERENCES monitors ON DELETE CASCADE,
      revision text NOT NULL, scanned timestamptz, deployed timestamptz, alerted timestamptz,
      PRIMARY KEY(monitor, revision)
    );
    CREATE TABLE IF NOT EXISTS monitor_advisory_settings (
      monitor uuid PRIMARY KEY REFERENCES monitors ON DELETE CASCADE, baseline uuid,
      catalog text, matches jsonb NOT NULL DEFAULT '[]'::jsonb
    );
    CREATE TABLE IF NOT EXISTS signal_endpoints (
      id uuid PRIMARY KEY, workspace uuid NOT NULL REFERENCES workspaces ON DELETE CASCADE,
      hostname text NOT NULL, proof text NOT NULL, due timestamptz NOT NULL DEFAULT now(),
      state text NOT NULL DEFAULT 'awaiting DNS verification', lease uuid, checked timestamptz, observation jsonb,
      UNIQUE(workspace,hostname)
    );
    CREATE TABLE IF NOT EXISTS monitor_advisory_events (
      id bigserial PRIMARY KEY, monitor uuid NOT NULL REFERENCES monitors ON DELETE CASCADE,
      advisory text NOT NULL, fingerprint text NOT NULL, active boolean NOT NULL,
      baseline uuid NOT NULL, details jsonb NOT NULL, created timestamptz NOT NULL DEFAULT now(),
      review jsonb
    );
    CREATE INDEX IF NOT EXISTS monitor_advisory_history ON monitor_advisory_events(monitor,advisory,id DESC);
    ALTER TABLE monitor_advisory_settings ADD COLUMN IF NOT EXISTS signal_catalog text;
    ALTER TABLE monitor_advisory_settings ADD COLUMN IF NOT EXISTS signal_baseline uuid;
    CREATE INDEX IF NOT EXISTS monitor_coverage_pending ON monitor_coverage(deployed)
      WHERE scanned IS NULL AND alerted IS NULL;
    INSERT INTO monitor_coverage(monitor,revision,scanned)
      SELECT m.id,split_part(r.revision,'@',1),m.successful FROM monitors m
      JOIN reports r ON r.id=m.baseline WHERE m.successful IS NOT NULL
      ON CONFLICT DO NOTHING;
    ALTER TABLE monitor_mail ADD COLUMN IF NOT EXISTS digest_group uuid;
    ALTER TABLE monitor_mail ADD COLUMN IF NOT EXISTS retry_after timestamptz NOT NULL DEFAULT now();
  `);
}
