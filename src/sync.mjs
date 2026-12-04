import { readFileSync } from "node:fs";
import { sessionKey } from "./session.mjs";
import { scan } from "./inventory.mjs";
export async function sync(
  directory,
  repository,
  revision,
  env = process.env,
  request = fetch,
  existingInventory,
) {
  const target = new URL(env.BUOY_API_URL ?? "http://127.0.0.1:4173");
  if (
    target.username ||
    target.password ||
    target.pathname !== "/" ||
    target.search ||
    target.hash ||
    !(
      target.protocol === "https:" ||
      (target.protocol === "http:" &&
        ["localhost", "127.0.0.1", "[::1]"].includes(target.hostname))
    )
  )
    throw Error("Choose an HTTPS API origin or localhost.");
  const key =
    env.BUOY_WRITE_KEY ??
    (env.BUOY_CREDENTIAL_FILE &&
      JSON.parse(readFileSync(env.BUOY_CREDENTIAL_FILE, "utf8")).keys.write) ??
    sessionKey(target.origin);
  if (!key) throw Error("Set BUOY_CREDENTIAL_FILE or BUOY_WRITE_KEY.");
  const inventory = existingInventory ?? scan(directory);
  if (inventory.coverage.skipped.length)
    throw Error("Resolve skipped sources before synchronization.");
  const response = await request(new URL("/v1/scans", target), {
    method: "POST",
    redirect: "error",
    signal: AbortSignal.timeout(20000),
    headers: {
      authorization: "Bearer " + key,
      "content-type": "application/json",
    },
    body: JSON.stringify({ repository, revision, inventory }),
  });
  if (!response.ok)
    throw Error("Inventory sync failed (" + response.status + ").");
  return response.json();
}
