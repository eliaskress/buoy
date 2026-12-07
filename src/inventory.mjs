import ignore from "ignore";
import { existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
import { extname, join } from "node:path";
import { createHash } from "node:crypto";
import { configuration } from "./configuration.mjs";
import { dependencies, manifestNames } from "./manifests.mjs";
import { analyzeSource, isSource } from "./source-adapter.mjs";
import { discoverNpm } from "./npm-inventory.mjs";

const excluded = new Set([
  "node_modules",
  "dist",
  "build",
  "coverage",
  "vendor",
  "Pods",
  "DerivedData",
  "__pycache__",
  "target",
]);
export function scan(root, { explainCoverage = false, dependencyDepth = 0 } = {}) {
  if (!Number.isInteger(dependencyDepth) || dependencyDepth < 0 || dependencyDepth > 8)
    throw Error("Dependency depth must be an integer from 0 to 8.");
  if (!lstatSync(root).isDirectory())
    throw new Error("Choose a repository directory.");
  const coverage = { analyzed: 0, unsupported: 0, excluded: 0, skipped: [] };
  function countEntry(category, reason, entry) {
    coverage[category]++;
    if (!explainCoverage) return;
    const type = entry.isDirectory() ? "directory" : entry.isSymbolicLink() ? "symlink" :
      entry.isFile() ? extname(entry.name).toLowerCase() || "(no extension)" : "(special file)";
    const reasons = coverage.breakdown[category];
    const counts = reasons[reason] ??= Object.create(null);
    counts[type] = (counts[type] ?? 0) + 1;
  }
  if (explainCoverage) coverage.breakdown = { unsupported: {}, excluded: {} };
  const findings = [];
  const occurrences = new Map();
  let dependencyEntries = 0, dependencyBytes = 0, dependencyLimit = false;
  function walk(relative, inherited = [], dependency) {
    if (dependency && dependencyLimit) return;
    const matchers = [...inherited];
    for (const filename of [".gitignore", ".buoyignore"]) {
      const config = join(root, relative, filename);
      if (!existsSync(config)) continue;
      const stat = lstatSync(config);
      if (stat.isFile() && stat.size <= 1024 * 1024)
        matchers.push({
          base: relative,
          filename,
          matcher: ignore().add(readFileSync(config, "utf8")),
        });
    }
    const entries = readdirSync(join(root, relative), { withFileTypes: true });
    entries.sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
    for (const entry of entries) {
      const name = entry.name;
      const file = relative ? relative + "/" + name : name;
      if (dependency && ++dependencyEntries > 10000) {
        coverage.skipped.push({ file: dependency.path, reason: "npm dependency entry limit" });
        dependencyLimit = true;
        return;
      }
      if (name.startsWith(".") || (excluded.has(name) && !(dependency && ["dist", "build"].includes(name)))) {
        countEntry("excluded", name.startsWith(".") ? "hidden path" : "built-in exclusion", entry);
        continue;
      }
      const path = join(root, file);
      const stat = lstatSync(path);
      let ignored = null;
      for (const { base, matcher, filename } of matchers) {
        const local = base ? file.slice(base.length + 1) : file;
        const rule = matcher.test(local + (stat.isDirectory() ? "/" : ""));
        if (rule.ignored) ignored = filename;
        if (rule.unignored) ignored = null;
      }
      if (ignored || /\.(?:min\.js|d\.ts|generated\.go)$/.test(name)) {
        countEntry("excluded", ignored ?? "generated filename", entry);
        continue;
      }
      if (stat.isDirectory()) {
        walk(file, matchers, dependency);
        if (dependency && dependencyLimit) return;
        continue;
      }
      if (!stat.isFile()) {
        if (dependency && stat.isSymbolicLink()) coverage.skipped.push({ file, reason: "linked dependency entry" });
        countEntry("excluded", "non-regular entry", entry);
        continue;
      }
      const manifest = !dependency && manifestNames.has(name);
      const config =
        !dependency && (/\.(?:conf|pem|crt)$/i.test(name) ||
        ["ssh_config", "sshd_config"].includes(name));
      const sourceFile = dependency ? /\.[cm]?[jt]sx?$/i.test(name) : isSource(name);
      if (!config && !manifest && !sourceFile) {
        countEntry("unsupported", "no adapter", entry);
        continue;
      }
      if (stat.size > 1024 * 1024) {
        coverage.skipped.push({ file, reason: "size limit" });
        continue;
      }
      if (dependency && (dependencyBytes += stat.size) > 32 * 1024 * 1024) {
        coverage.skipped.push({ file, reason: "npm dependency byte limit" });
        dependencyLimit = true;
        return;
      }
      const source = readFileSync(path, "utf8");
      if ((manifest || config) && source.includes("\0")) {
        coverage.skipped.push({ file, reason: "binary source" });
        continue;
      }
      const { findings: matches, reason } = manifest || config
        ? { findings: config ? configuration(file, source) : dependencies(file, source), reason: "syntax error" }
        : analyzeSource(file, source);
      if (!matches) {
        coverage.skipped.push({ file, reason });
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
        findings.push({
          id, ...finding,
          ...(dependency && { dependency: { ...dependency, source: file.slice(dependency.path.length + 1) } }),
        });
      }
    }
  }
  walk("");
  if (dependencyDepth) {
    const packages = discoverNpm(root, dependencyDepth, coverage.skipped);
    const priorAnalyzed = coverage.analyzed;
    coverage.dependencies = { ecosystem: "npm", depth: dependencyDepth, packages: packages.length, analyzed: 0 };
    for (const dependency of packages) {
      if (dependencyLimit) break;
      walk(dependency.path, [], dependency);
    }
    coverage.dependencies.analyzed = coverage.analyzed - priorAnalyzed;
  }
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
  if ((before.coverage.dependencies?.depth ?? 0) !== (after.coverage.dependencies?.depth ?? 0))
    throw Error("Compare inventories with the same dependency scan depth.");
  const previous = new Set(before.findings.map((f) => f.id));
  const current = new Set(after.findings.map((f) => f.id));
  const changes = {
    added: after.findings.filter((f) => !previous.has(f.id)),
    removed: before.findings.filter((f) => !current.has(f.id)),
  };
  if (after.coverage.dependencies) {
    const prior = new Map(before.findings.filter(f => f.dependency).map(f => [f.id, f]));
    const provenance = ({ name, version, path, source, relationship, chain }) =>
      JSON.stringify([name, version, path, source, relationship, chain.map(p => [p.name, p.version])]);
    changes.dependencyUpdates = after.findings.flatMap(f => {
      const previous = prior.get(f.id);
      return previous && f.dependency && provenance(previous.dependency) !== provenance(f.dependency)
        ? [{ before: previous, after: f }] : [];
    });
  }
  return changes;
}
