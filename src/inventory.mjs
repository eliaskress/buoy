import ignore from "ignore";
import { existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { configuration } from "./configuration.mjs";
import { dependencies, manifestNames } from "./manifests.mjs";
import { analyzeGo } from "./go.mjs";
import { analyze } from "./analyze.mjs";

const excluded = new Set([
  "node_modules",
  "dist",
  "build",
  "coverage",
  "vendor",
  "__pycache__",
  "target",
]);
export function scan(root) {
  if (!lstatSync(root).isDirectory())
    throw new Error("Choose a repository directory.");
  const coverage = { analyzed: 0, unsupported: 0, excluded: 0, skipped: [] };
  const findings = [];
  const occurrences = new Map();
  function walk(relative, inherited = []) {
    const matchers = [...inherited];
    for (const filename of [".gitignore", ".buoyignore"]) {
      const config = join(root, relative, filename);
      if (!existsSync(config)) continue;
      const stat = lstatSync(config);
      if (stat.isFile() && stat.size <= 1024 * 1024)
        matchers.push({
          base: relative,
          matcher: ignore().add(readFileSync(config, "utf8")),
        });
    }
    for (const name of readdirSync(join(root, relative)).sort()) {
      const file = relative ? relative + "/" + name : name;
      if (name.startsWith(".") || excluded.has(name)) {
        coverage.excluded++;
        continue;
      }
      const path = join(root, file);
      const stat = lstatSync(path);
      let ignored = false;
      for (const { base, matcher } of matchers) {
        const local = base ? file.slice(base.length + 1) : file;
        const rule = matcher.test(local + (stat.isDirectory() ? "/" : ""));
        if (rule.ignored) ignored = true;
        if (rule.unignored) ignored = false;
      }
      if (ignored || /\.(?:min\.js|d\.ts|generated\.go)$/.test(name)) {
        coverage.excluded++;
        continue;
      }
      if (stat.isDirectory()) {
        walk(file, matchers);
        continue;
      }
      if (!stat.isFile()) {
        coverage.excluded++;
        continue;
      }
      const python = name.endsWith(".py");
      const go = name.endsWith(".go");
      const manifest = manifestNames.has(name);
      const config =
        /\.(?:conf|pem|crt)$/i.test(name) ||
        ["ssh_config", "sshd_config"].includes(name);
      if (
        !config &&
        !manifest &&
        !python &&
        !go &&
        !/\.[cm]?[jt]sx?$/i.test(name)
      ) {
        coverage.unsupported++;
        continue;
      }
      if (stat.size > 1024 * 1024) {
        coverage.skipped.push({ file, reason: "size limit" });
        continue;
      }
      const source = readFileSync(path, "utf8");
      const script = /\.[cm]?[jt]sx?$/i.test(name);
      // JS strings may contain literal NULs. Let the syntax parser validate UTF-8 scripts.
      if (source.includes("\0") && (!script || source.includes("\uFFFD"))) {
        coverage.skipped.push({ file, reason: "binary source" });
        continue;
      }
      let matches;
      if (python) {
        const parser = fileURLToPath(
          new URL("./python_adapter.py", import.meta.url),
        );
        const result = spawnSync("python3", ["-I", "-S", parser], {
          input: source,
          encoding: "utf8",
          timeout: 5000,
        });
        if (result.status !== 0) {
          coverage.skipped.push({
            file,
            reason: "Python parser unavailable or failed",
          });
          continue;
        }
        matches = JSON.parse(result.stdout)?.map((f) => ({ file, ...f }));
      } else {
        if (config) matches = configuration(file, source);
        else if (manifest) matches = dependencies(file, source);
        else matches = go ? analyzeGo(file, source) : analyze(file, source);
      }
      if (!matches) {
        coverage.skipped.push({ file, reason: "syntax error" });
        continue;
      }
      coverage.analyzed++;
      for (const finding of matches) {
        const key = JSON.stringify([
          file,
          finding.library,
          finding.method,
          finding.algorithm,
        ]);
        const occurrence = occurrences.get(key) ?? 0;
        occurrences.set(key, occurrence + 1);
        const id = createHash("sha256")
          .update(key + "/" + occurrence)
          .digest("hex");
        findings.push({ id, ...finding });
      }
    }
  }
  walk("");
  return { version: 1, adapter: "buoy-static-v1", coverage, findings };
}

export function diff(before, after) {
  for (const report of [before, after]) {
    if (
      report?.version !== 1 ||
      report.adapter !== "buoy-static-v1" ||
      !Array.isArray(report.findings) ||
      !Array.isArray(report.coverage?.skipped) ||
      report.findings.some((f) => !/^[a-f0-9]{64}$/.test(f?.id))
    )
      throw new Error("Expected a Buoy inventory.");
    if (report.coverage.skipped.length)
      throw new Error(
        "Resolve skipped source files before comparing inventories.",
      );
  }
  const previous = new Set(before.findings.map((f) => f.id));
  const current = new Set(after.findings.map((f) => f.id));
  return {
    added: after.findings.filter((f) => !previous.has(f.id)),
    removed: before.findings.filter((f) => !current.has(f.id)),
  };
}
