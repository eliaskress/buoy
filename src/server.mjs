import { billing } from "./billing.mjs";
import http from "node:http";
import { mkdirSync, writeFileSync } from "node:fs";
import { resolve, join } from "node:path";
import { database, createWorkspace } from "./store.mjs";
import { api } from "./service.mjs";

const root = resolve(process.env.BUOY_HOME ?? ".buoy");
mkdirSync(root, { recursive: true, mode: 0o700 });
const db = await database(join(root, "postgres"));
if (process.argv[2] === "init") {
  const result = await createWorkspace(
    db,
    process.argv[3] ?? "Local workspace",
  );
  const filename = join(root, result.id + ".json");
  writeFileSync(filename, JSON.stringify(result, null, 2), {
    mode: 0o600,
    flag: "wx",
  });
  console.log("Workspace credentials saved to " + filename);
  await db.close();
} else {
  const port = Number(process.env.PORT ?? 4173),
    host = process.env.BUOY_CONTAINER === "1" ? "0.0.0.0" : "127.0.0.1",
    dispatch = api(db, {
      signal: process.env.BUOY_SIGNAL_LOCAL === "1" && host === "127.0.0.1" ? await (await import("./signal-http.mjs")).localSignal(db,root) : null,
      payments: billing({
        key: process.env.BUOY_STRIPE_TEST_KEY,
        secret: process.env.BUOY_STRIPE_WEBHOOK_SECRET,
        price: process.env.BUOY_STRIPE_PRICE,
        returnUrl: "http://127.0.0.1:" + port + "/",
      }),
      requireMonitoringSubscription:
        process.env.BUOY_REQUIRE_SUBSCRIPTION === "1",
      authorizedHosts: (process.env.BUOY_AUTHORIZED_HOSTS ?? "")
        .toLowerCase()
        .split(",")
        .filter(Boolean),
    });
  const server = http.createServer(async (req, res) => {
    if (
      req.headers.host !== "127.0.0.1:" + port &&
      req.headers.host !== "localhost:" + port
    ) {
      res.writeHead(400).end();
      return;
    }
    try {
      const chunks = [];
      let bytes = 0;
      for await (const chunk of req) {
        bytes += chunk.length;
        if (bytes > 16 * 1024 * 1024) {
          res.writeHead(413).end();
          return;
        }
        chunks.push(chunk);
      }
      const response = await dispatch(
        new Request("http://" + host + ":" + port + (req.url ?? "/"), {
          method: req.method,
          headers: req.headers,
          body: chunks.length ? Buffer.concat(chunks) : undefined,
        }),
      );
      res.writeHead(response.status, Object.fromEntries(response.headers));
      res.end(Buffer.from(await response.arrayBuffer()));
    } catch {
      res.writeHead(400).end();
    }
  });
  server.requestTimeout = 15000;
  server.headersTimeout = 10000;
  server.on("error", async (e) => {
    console.error("Local listener:", e.code);
    await db.close();
    process.exitCode = 1;
  });
  const shutdown = () => server.close(() => db.close().catch(() => { process.exitCode = 1; }));
  process.once("SIGTERM", shutdown);
  process.once("SIGINT", shutdown);
  server.listen(port, host, () =>
    console.log("Buoy is running at http://" + host + ":" + port),
  );
}
