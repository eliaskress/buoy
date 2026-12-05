// Commands operate only on the loopback Signal service and its private local state.
import { readFileSync, existsSync, mkdirSync, writeFileSync } from "node:fs";
import { resolve, join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawn } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";
import { database, createWorkspace } from "../src/store.mjs";

const project = fileURLToPath(new URL("../", import.meta.url));
const root = resolve(
  process.env.BUOY_HOME ?? join(project, ".buoy", "signal-local"),
);
const credentials = join(root, "workspace.json");
const port = Number(process.env.PORT ?? 4175);
const origin = "http://127.0.0.1:" + port;
const [command = "start", arg] = process.argv.slice(2);
const read = (filename) => JSON.parse(readFileSync(filename, "utf8"));
async function request(path, key, body) {
  const res = await fetch(origin + path, {
    method: body ? "POST" : "GET",
    headers: {
      authorization: "Bearer " + key,
      "content-type": "application/json",
    },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(15000),
  });
  const data = await res.json();
  if (!res.ok) throw Error(data.error ?? "HTTP " + res.status);
  return data;
}
async function main() {
  if (command === "start") {
    mkdirSync(root, { mode: 0o700, recursive: true });
    // Check the port before touching the single-process PGlite directory.
    const { createServer } = await import("node:net");
    await new Promise((ok, fail) => {
      const check = createServer();
      check.once("error", fail);
      check.listen(port, "127.0.0.1", () => check.close(ok));
    });
    if (!existsSync(credentials)) {
      const db = await database(join(root, "postgres"));
      try {
        writeFileSync(
          credentials,
          JSON.stringify(await createWorkspace(db, "Local Signal evaluation")),
          { mode: 0o600, flag: "wx" },
        );
      } finally {
        await db.close();
      }
    }
    const child = spawn(process.execPath, ["src/server.mjs"], {
      cwd: project,
      stdio: "inherit",
      env: {
        ...process.env,
        BUOY_HOME: root,
        BUOY_CONTAINER: "0",
        PORT: String(port),
        BUOY_SIGNAL_LOCAL: "1",
      },
    });
    for (const sig of ["SIGINT", "SIGTERM"])
      process.once(sig, () => child.kill(sig));
    child.on("exit", (code) => {
      process.exitCode = code ?? 0;
    });
    try {
      let ready = false;
      for (let i = 0; i < 100 && child.exitCode === null; i++) {
        try {
          const r = await fetch(origin + "/advisories.json");
          ready = r.ok;
        } catch {}
        if (ready) break;
        await delay(100);
      }
      if (!ready) throw Error("Signal did not start.");
      await request("/v1/scans", read(credentials).keys.write, {
        repository: "jshttp/etag",
        revision: "9b1e3e41df31cda4080833c187120b91a7ce8327",
        inventory: read(join(project, "examples/etag/inventory.json")),
      });
      console.log("Open " + origin + "/signal");
    } catch (e) {
      child.kill();
      throw e;
    }
  } else if (command === "publish" && arg) {
    console.log(
      await request(
        "/v1/signal/catalog",
        readFileSync(join(root, "signal-editor.key"), "utf8"),
        read(arg),
      ),
    );
  } else if (command === "inbox") {
    console.log(
      JSON.stringify(
        await request("/v1/signal/events", read(credentials).keys.read),
        null,
        2,
      ),
    );
  } else if (command === "ack" && /^\d+$/.test(arg)) {
    console.log(
      await request(
        "/v1/signal/events/" + arg + "/acknowledge",
        read(credentials).keys.admin,
        {},
      ),
    );
  } else if (command === "copy-admin-key" && process.platform === "darwin") {
    const child = spawn("pbcopy", [], { stdio: ["pipe", "ignore", "inherit"] });
    child.stdin.end(read(credentials).keys.admin);
    child.on("exit", (code) => {
      process.exitCode = code ?? 1;
    });
  } else
    throw Error(
      "Choose start, inbox, ack <event-id>, publish <reviewed-file.json>, or copy-admin-key (macOS).",
    );
}
main().catch((e) => {
  console.error(e.message);
  process.exitCode = 1;
});
