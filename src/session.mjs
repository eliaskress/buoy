import {
  chmodSync,
  mkdirSync,
  writeFileSync,
  readFileSync,
  renameSync,
  rmSync,
} from "node:fs";
import { homedir } from "node:os";
import { join, dirname } from "node:path";
import { randomUUID } from "node:crypto";
const sessionPath = () =>
  join(
    process.env.BUOY_CONFIG_HOME ?? join(homedir(), ".config", "buoy"),
    "session.json",
  );
export function saveSession(key, origin) {
  const url = new URL(origin);
  if (
    !/^[a-zA-Z0-9_-]{43}$/.test(key) ||
    url.origin !== origin ||
    (url.protocol !== "https:" &&
      !(
        url.protocol === "http:" &&
        ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)
      ))
  )
    throw Error("A workspace key and HTTPS or local API origin are required.");
  const path = sessionPath(),
    temporary = path + "." + randomUUID();
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  writeFileSync(temporary, JSON.stringify({ key, origin }), {
    mode: 0o600,
    flag: "wx",
  });
  renameSync(temporary, path);
  chmodSync(path, 0o600);
}
export function sessionKey(origin) {
  try {
    const data = JSON.parse(readFileSync(sessionPath(), "utf8"));
    return data.origin === origin ? data.key : undefined;
  } catch (error) {
    if (error.code === "ENOENT") return;
    throw error;
  }
}
export function clearSession() {
  rmSync(sessionPath(), { force: true });
}
