import { readFileSync } from "node:fs";
import { matchesEvidence } from "./crypto-evidence.mjs";
export const policies = JSON.parse(
  readFileSync(new URL("./policies.json", import.meta.url)),
);
export function assess(report, selected = policies) {
  return report.findings.flatMap((f) =>
    selected
      .filter(p => matchesEvidence(f, p.algorithms, p.purposes))
      .map((policy) => ({
        finding: f.id,
        file: f.file,
        line: f.line,
        algorithm: f.algorithm,
        policy,
      })),
  );
}
export function cbom(report) {
  const assets = new Map();
  const libraryRef = f => f.dependency ? "npm:" + f.dependency.path + "@" + f.dependency.version : "library:" + f.library;
  for (const finding of report.findings) {
    const { algorithm, library } = finding;
    const lib = libraryRef(finding);
    if (!assets.has(lib)) {
      const pkg = finding.dependency;
      assets.set(lib, {
        type: "library", "bom-ref": lib, name: pkg?.name ?? library,
        ...(pkg && { version: pkg.version, properties: [
          { name: "buoy:npm:path", value: pkg.path },
          { name: "buoy:npm:chain", value: pkg.chain.map(({ name, version }) => name + "@" + version).join(" > ") },
        ] }),
      });
    }
    if (algorithm) {
      const assetType =
        finding.purpose === "configured TLS protocol"
          ? "protocol"
          : "algorithm";
      const ref = assetType + ":" + algorithm;
      assets.set(ref, {
        type: "cryptographic-asset",
        "bom-ref": ref,
        name: algorithm,
        cryptoProperties: { assetType },
      });
    }
  }
  const deps = new Map();
  for (const f of report.findings) {
    const lib = libraryRef(f);
    if (!deps.has(lib)) deps.set(lib, new Set());
    if (f.algorithm)
      deps
        .get(lib)
        .add(
          (f.purpose === "configured TLS protocol"
            ? "protocol:"
            : "algorithm:") + f.algorithm,
        );
  }
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    version: 1,
    components: [...assets.values()],
    dependencies: [...deps].map(([lib, ids]) => ({
      ref: lib,
      dependsOn: [...ids].sort(),
    })),
  };
}
