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
    ALTER TABLE monitor_mail ADD COLUMN IF NOT EXISTS retry_after timestamptz NOT NULL DEFAULT now();
  `);
}
