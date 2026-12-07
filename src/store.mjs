import { randomUUID, createHash, randomBytes } from "node:crypto";
import { npmDirectory, npmName } from "./npm-inventory.mjs";

const digest = (value) => createHash("sha256").update(value).digest("hex");
export async function database(directory) {
  const { PGlite } = await import("@electric-sql/pglite");
  const db = new PGlite(directory);
  await initialize(db);
  return db;
}
export async function initialize(db) {
  await db.exec(`
    CREATE TABLE IF NOT EXISTS workspaces (id uuid PRIMARY KEY, name text NOT NULL);
    CREATE TABLE IF NOT EXISTS credentials (digest text PRIMARY KEY, workspace uuid REFERENCES workspaces, scope text NOT NULL);
    CREATE TABLE IF NOT EXISTS reports (id uuid PRIMARY KEY, workspace uuid REFERENCES workspaces,
      repository text NOT NULL, revision text NOT NULL, recorded_at timestamptz NOT NULL DEFAULT now(),
      checksum text NOT NULL, inventory jsonb NOT NULL, UNIQUE(workspace,repository,revision));
    CREATE TABLE IF NOT EXISTS cbom_imports (id uuid PRIMARY KEY, workspace uuid REFERENCES workspaces, content_hash text NOT NULL, imported_at timestamptz DEFAULT now(), components jsonb NOT NULL, UNIQUE(workspace,content_hash));
    CREATE TABLE IF NOT EXISTS customers (workspace uuid PRIMARY KEY REFERENCES workspaces, customer text UNIQUE NOT NULL);
    CREATE TABLE IF NOT EXISTS billing_events (id text PRIMARY KEY, kind text NOT NULL, received_at timestamptz NOT NULL);
    CREATE TABLE IF NOT EXISTS assessments (id uuid PRIMARY KEY, workspace uuid REFERENCES workspaces, observation jsonb NOT NULL);
    CREATE INDEX IF NOT EXISTS reports_history ON reports(workspace, repository, recorded_at DESC);
  `);
}
export async function createWorkspace(db, name) {
  const id = randomUUID();
  const keys = {};
  await db.transaction(async (tx) => {
    await tx.query("INSERT INTO workspaces VALUES ($1,$2)", [id, name]);
    for (const scope of ["read", "write", "admin"]) {
      keys[scope] = randomBytes(32).toString("base64url");
      await tx.query("INSERT INTO credentials VALUES ($1,$2,$3)", [
        digest(keys[scope]),
        id,
        scope,
      ]);
    }
  });
  return { id, keys };
}
export async function identity(db, key) {
  if (!key || key.length !== 43) return null;
  return (
    await db.query("SELECT workspace,scope FROM credentials WHERE digest=$1", [
      digest(key),
    ])
  ).rows[0];
}
export class RequestError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}
export function normalize(input) {
  if (
    input?.version !== 1 ||
    input.adapter !== "buoy-static-v1" ||
    !Array.isArray(input.findings) ||
    input.findings.length > 50000 ||
    !Array.isArray(input.coverage?.skipped) ||
    input.coverage.skipped.length
  )
    throw new RequestError(422, "Expected a complete Buoy inventory.");
  const clean = {
    version: 1,
    adapter: input.adapter,
    coverage: {},
    findings: [],
  };
  for (const key of ["analyzed", "unsupported", "excluded"]) {
    const n = input.coverage[key];
    if (!Number.isSafeInteger(n) || n < 0)
      throw new RequestError(422, "Invalid coverage.");
    clean.coverage[key] = n;
  }
  clean.coverage.skipped = [];
  const dependencies = input.coverage.dependencies;
  if (dependencies !== undefined) {
    if (dependencies?.ecosystem !== "npm" || !Number.isInteger(dependencies.depth) ||
        dependencies.depth < 1 || dependencies.depth > 8 ||
        !Number.isInteger(dependencies.packages) || dependencies.packages < 0 || dependencies.packages > 200 ||
        !Number.isInteger(dependencies.analyzed) || dependencies.analyzed < 0 ||
        dependencies.analyzed > clean.coverage.analyzed || dependencies.analyzed > 10000)
      throw new RequestError(422, "Invalid dependency scan coverage.");
    const { ecosystem, depth, packages, analyzed } = dependencies;
    clean.coverage.dependencies = { ecosystem, depth, packages, analyzed };
  }
  const ids = new Set();
  for (const f of input.findings) {
    if (
      !f ||
      typeof f.id !== "string" ||
      !/^[0-9a-f]{64}$/.test(f.id) ||
      ids.has(f.id) ||
      !Number.isSafeInteger(f.line) ||
      f.line < 1 ||
      typeof f.file !== "string" ||
      f.file.length > 1024 ||
      /[\x00-\x1f]/.test(f.file) ||
      f.file.startsWith("/") ||
      f.file.split("/").includes("..") ||
      !["library", "method", "purpose", "evidence"].every(
        (k) => typeof f[k] === "string" && f[k].length <= 100,
      ) ||
      !(
        f.algorithm === null ||
        (typeof f.algorithm === "string" && f.algorithm.length <= 80)
      )
    )
      throw new RequestError(422, "Invalid observation.");
    ids.add(f.id);
    const finding = Object.fromEntries(
        [
          "id",
          "file",
          "line",
          "library",
          "method",
          "purpose",
          "algorithm",
          "evidence",
        ].map((k) => [k, f[k]]),
    );
    if (f.dependency !== undefined) {
      const d = f.dependency;
      const coordinate = part => npmName(part?.name) && part.name.length <= 214 &&
        typeof part.version === "string" && /^[0-9][a-zA-Z0-9.+-]{0,79}$/.test(part.version);
      if (!dependencies || !coordinate(d) || !npmDirectory(d.path) || typeof d.source !== "string" ||
          !d.source || f.file !== d.path + "/" + d.source || d.source.split("/").some(x => !x || x === ".") ||
          !Array.isArray(d.chain) || !d.chain.length || d.chain.length > dependencies.depth ||
          !d.chain.every(coordinate) || d.chain.at(-1).name !== d.name || d.chain.at(-1).version !== d.version ||
          d.relationship !== (d.chain.length === 1 ? "direct" : "transitive"))
        throw new RequestError(422, "Invalid dependency provenance.");
      const { name, version, path, source, relationship } = d;
      finding.dependency = { name, version, path, chain: d.chain.map(({ name, version }) => ({ name, version })), relationship, source };
    }
    clean.findings.push(finding);
  }
  return clean;
}
export async function record(db, workspace, repository, revision, raw) {
  if (
    ![repository, revision].every(
      (s) =>
        typeof s === "string" && /^[a-zA-Z0-9][a-zA-Z0-9_.@/-]{0,159}$/.test(s),
    )
  )
    throw new RequestError(422, "Invalid repository or revision.");
  const body = JSON.stringify(normalize(raw)),
    checksum = digest(body);
  const result = await db.query(
    `INSERT INTO reports(id,workspace,repository,revision,checksum,inventory)
    VALUES($1,$2,$3,$4,$5,$6::text::jsonb) ON CONFLICT(workspace,repository,revision)
    DO UPDATE SET checksum=reports.checksum WHERE reports.checksum=excluded.checksum RETURNING id`,
    [randomUUID(), workspace, repository, revision, checksum, body],
  );
  if (!result.rows.length)
    throw new RequestError(409, "Revision already has a different inventory.");
  return result.rows[0];
}
