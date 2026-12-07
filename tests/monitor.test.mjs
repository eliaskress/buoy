import test from "node:test";
import assert from "node:assert/strict";
import {
  mkdtempSync,
  readFileSync,
  writeFileSync,
  mkdirSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { monitor } from "../src/monitor.mjs";
test("monitor atomically retains the last complete inventory and preserves revision history across restarts", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "buoy-monitor-")),
    repo = join(root, "repo"),
    output = join(root, "workspace");
  mkdirSync(repo);
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const path = join(repo, "a.js"),
    html = () => readFileSync(join(output, "index.html"), "utf8");
  const context = () => JSON.parse(html().match(/id="context">([^<]*)</)[1]);
  writeFileSync(path, "import c from 'crypto';c.createHash('sha256')");
  await monitor(repo, output, true);
  assert.equal(context().history.length, 1);
  writeFileSync(path, "import c from 'crypto';c.createHash('sha1')");
  await monitor(repo, output, true);
  assert.equal(context().changes.added[0].algorithm, "sha1");
  assert.equal(context().reviews.length, 1);
  await monitor(repo, output, true);
  assert.equal(context().history.length, 2);
  assert.equal(context().changes.removed[0].algorithm, "sha256");
  const before = html();
  writeFileSync(path, "import {");
  await assert.rejects(monitor(repo, output, true), /Incomplete scan/);
  assert.equal(html(), before);
});

test("local monitoring preserves native observations and tracks changes", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "buoy-native-monitor-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const repo = join(root, "repo");
  const output = join(root, "workspace");
  mkdirSync(repo);
  const path = join(repo, "Crypto.swift");
  writeFileSync(path, "import CryptoKit\nlet digest = Insecure.MD5.hash(data: bytes)\n");
  await monitor(repo, output, true);
  writeFileSync(path, "import CryptoKit\nlet digest = SHA256.hash(data: bytes)\n");
  await monitor(repo, output, true);
  const html = readFileSync(join(output, "index.html"), "utf8");
  const context = JSON.parse(html.match(/id="context">([^<]*)</)[1]);
  assert.equal(context.history.length, 2);
  assert.equal(context.changes.added[0].algorithm, "sha-256");
  assert.equal(context.changes.removed[0].algorithm, "md5");
});
