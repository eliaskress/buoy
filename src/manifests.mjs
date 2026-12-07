const packages = new Set([
  "jose",
  "jsonwebtoken",
  "crypto-js",
  "expo-crypto",
  "react-native-quick-crypto",
  "node-forge",
  "bcrypt",
  "bcryptjs",
  "argon2",
  "tweetnacl",
  "libsodium-wrappers",
  "pyjwt",
  "cryptography",
  "pycryptodome",
  "pyopenssl",
  "golang.org/x/crypto",
]);
export const manifestNames = new Set([
  "package.json",
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "requirements.txt",
  "Pipfile.lock",
  "uv.lock",
  "poetry.lock",
  "go.mod",
  "go.sum",
]);
export function dependencies(file, text) {
  const name = file.split("/").pop(),
    names = new Set();
  if (["package.json", "package-lock.json", "Pipfile.lock"].includes(name)) {
    let manifest;
    try {
      manifest = JSON.parse(text);
    } catch {
      return null;
    }
    if (!manifest || typeof manifest !== "object" || Array.isArray(manifest))
      return null;
    if (name === "package-lock.json") {
      for (const path of Object.keys(manifest.packages ?? {})) {
        const lib = path.split("node_modules/").at(-1);
        if (packages.has(lib)) names.add(lib);
      }
    }
    if (name === "Pipfile.lock") {
      for (const section of ["default", "develop"]) {
        for (const lib of Object.keys(manifest[section] ?? {}))
          if (packages.has(lib.toLowerCase())) names.add(lib.toLowerCase());
      }
    }
    for (const group of [
      "dependencies",
      "optionalDependencies",
      "devDependencies",
      "peerDependencies",
    ]) {
      for (const lib of Object.keys(manifest[group] ?? {}))
        if (packages.has(lib)) names.add(lib);
    }
  } else if (name === "uv.lock" || name === "poetry.lock") {
    let inPackage = false;
    for (const raw of text.split("\n")) {
      const line = raw.trim();
      if (line.startsWith("[")) {
        inPackage = line === "[[package]]";
        continue;
      }
      if (inPackage) {
        const lib = line
          .match(/^name\s*=\s*["']([A-Za-z0-9_-]+)["']\s*(?:#.*)?$/)?.[1]
          ?.toLowerCase();
        if (packages.has(lib)) names.add(lib);
      }
    }
  } else if (name === "pnpm-lock.yaml" || name === "yarn.lock") {
    let inPackages = false;
    for (const line of text.split("\n")) {
      if (name === "pnpm-lock.yaml" && /^[a-zA-Z]/.test(line))
        inPackages = /^(packages|snapshots):\s*$/.test(line);
      const lib =
        name === "pnpm-lock.yaml"
          ? inPackages
            ? line.match(/^  ['"]?([a-z0-9-]+)@[^:]+:/)?.[1]
            : null
          : line.match(/^['"]?([a-z0-9-]+)@[^:]+:/)?.[1];
      if (packages.has(lib)) names.add(lib);
    }
  } else if (name === "go.sum") {
    for (const line of text.split("\n"))
      if (/^golang\.org\/x\/crypto\s+v/.test(line))
        names.add("golang.org/x/crypto");
  } else if (name === "requirements.txt") {
    for (const line of text.split("\n")) {
      const lib = line
        .trim()
        .match(/^([a-z0-9-]+)(?=\s|[;~>=<!\[]|$)/i)?.[1]
        ?.toLowerCase();
      if (packages.has(lib)) names.add(lib);
    }
  } else if (name === "go.mod") {
    for (const line of text.split("\n"))
      if (/^\s*(?:require\s+)?golang\.org\/x\/crypto\s+v/.test(line))
        names.add("golang.org/x/crypto");
  }
  return [...names].sort().map((library) => ({
    file,
    line: 1,
    library,
    method: "manifest declaration",
    purpose: "dependency",
    algorithm: null,
    evidence: /lock|go\.sum/.test(name)
      ? "dependency in lockfile"
      : "dependency declared",
  }));
}
