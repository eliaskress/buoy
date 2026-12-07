import { lstatSync, readFileSync } from "node:fs";
import { join } from "node:path";

const namePattern = /^(?:@[a-zA-Z0-9_.-]+\/)?[a-zA-Z0-9_.-]+$/;
export const npmName = name => typeof name === "string" && name.length <= 214 && namePattern.test(name) &&
  name.split("/").every(part => part !== "." && part !== ".." && part !== "@." && part !== "@..");
export const npmDirectory = path => typeof path === "string" &&
  path.startsWith("node_modules/") && path.slice("node_modules/".length).split("/node_modules/").every(npmName);

function stat(root, relative) {
  try {
    return lstatSync(join(root, relative));
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
}

function metadata(root, file, maxBytes) {
  const info = stat(root, file);
  if (!info?.isFile() || info.size > maxBytes) throw Error("unavailable, linked or oversized metadata");
  return JSON.parse(readFileSync(join(root, file), "utf8"));
}

function installedPath(root, path) {
  let prefix = "";
  for (const segment of path.split("/")) {
    prefix += (prefix ? "/" : "") + segment;
    const info = stat(root, prefix);
    if (!info?.isDirectory()) return info ? "linked or non-directory installation" : "installed source missing";
  }
  return null;
}

function runtimeNames(metadata) {
  return [...new Set([
    ...Object.keys(metadata?.dependencies ?? {}),
    ...Object.keys(metadata?.optionalDependencies ?? {}),
    ...Object.keys(metadata?.peerDependencies ?? {}),
  ])].sort();
}

export function discoverNpm(root, depth, skipped) {
  let lock, manifest;
  const fail = (file, reason) => skipped.push({ file, reason: "npm dependency: " + reason });
  try {
    lock = metadata(root, "package-lock.json", 16 * 1024 * 1024);
    manifest = metadata(root, "package.json", 1024 * 1024);
    if (![2, 3].includes(lock?.lockfileVersion) || !lock.packages?.[""]) throw Error();
    for (const key of ["dependencies", "optionalDependencies", "peerDependencies"]) {
      const declared = manifest[key] ?? {};
      const locked = lock.packages[""][key] ?? {};
      if (JSON.stringify(Object.entries(declared).sort()) !== JSON.stringify(Object.entries(locked).sort())) throw Error();
    }
  } catch {
    fail("package-lock.json", "a current npm v2/v3 lockfile and root manifest are required");
    return [];
  }
  const visited = new Set();
  const pending = [];
  const packages = [];
  let packageLimit = false;
  function add(parent, dependencyName) {
    if (!npmName(dependencyName)) {
      fail(parent?.path ?? "package-lock.json", "invalid dependency name");
      return;
    }
    let prefix = parent?.path ?? "";
    let path;
    for (;;) {
      path = (prefix ? prefix + "/" : "") + "node_modules/" + dependencyName;
      if (Object.hasOwn(lock.packages, path) || installedPath(root, path) !== "installed source missing") break;
      if (!prefix) {
        fail(path, "runtime dependency missing from the lockfile and installation");
        return;
      }
      prefix = prefix.slice(0, Math.max(0, prefix.lastIndexOf("/node_modules/")));
    }
    if (visited.has(path)) return;
    if ((parent?.chain.length ?? 0) >= depth) {
      fail(path, "depth limit");
      return;
    }
    if (visited.size >= 200) {
      if (!packageLimit) fail("package-lock.json", "package limit");
      packageLimit = true;
      return;
    }
    visited.add(path);
    pending.push({ path, dependencyName, parent });
  }
  for (const name of runtimeNames(manifest)) add(null, name);
  for (const { path, dependencyName, parent } of pending) {
    const locked = Object.hasOwn(lock.packages, path) ? lock.packages[path] : null;
    const unsafe = installedPath(root, path);
    if (unsafe || !locked || locked.link) {
      fail(path, unsafe ?? "installed package is missing from the lockfile or linked");
      continue;
    }
    let installed;
    try { installed = metadata(root, path + "/package.json", 1024 * 1024); }
    catch { fail(path, "installed package metadata unavailable"); continue; }
    const name = locked.name ?? dependencyName;
    const { version } = locked;
    if (!npmName(name) || typeof version !== "string" || !/^[0-9][a-zA-Z0-9.+-]{0,79}$/.test(version) ||
        name !== installed.name || version !== installed.version ||
        JSON.stringify(runtimeNames(locked)) !== JSON.stringify(runtimeNames(installed))) {
      fail(path, "installed package identity or runtime dependencies differ from the lockfile");
      continue;
    }
    const chain = [...(parent?.chain ?? []), { name, version }];
    const pkg = { name, version, path, chain, relationship: parent ? "transitive" : "direct" };
    packages.push(pkg);
    for (const dependency of runtimeNames(installed)) add(pkg, dependency);
  }
  return packages;
}
