import { readFileSync } from "node:fs";
import { resolve, join } from "node:path";
import { api } from "./service.mjs";
import { database } from "./store.mjs";

const [method, path, bodyFile] = process.argv.slice(2);
if (
  !["GET", "POST"].includes(method) ||
  !path?.startsWith("/v1/") ||
  !process.env.BUOY_CREDENTIAL_FILE
) {
  console.error(
    "Set BUOY_CREDENTIAL_FILE, then run node src/local-api.mjs GET /v1/repositories or POST /v1/scans request.json",
  );
  process.exitCode = 2;
} else {
  const { keys } = JSON.parse(
    readFileSync(process.env.BUOY_CREDENTIAL_FILE, "utf8"),
  );
  const db = await database(
    join(resolve(process.env.BUOY_HOME ?? ".buoy"), "postgres"),
  );
  try {
    const request = new Request(new URL(path, "http://127.0.0.1"), {
      method,
      headers: {
        authorization: "Bearer " + (method === "GET" ? keys.read : keys.write),
        "content-type": "application/json",
      },
      body: bodyFile ? readFileSync(bodyFile) : undefined,
    });
    const response = await api(db)(request);
    console.log(await response.text());
    if (!response.ok) process.exitCode = 2;
  } finally {
    await db.close();
  }
}
