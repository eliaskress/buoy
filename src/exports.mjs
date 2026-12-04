import { readFileSync } from "node:fs";
export const policies = JSON.parse(
  readFileSync(new URL("./policies.json", import.meta.url)),
);
export function assess(report, selected = policies) {
  return report.findings.flatMap((f) =>
    selected
      .filter(
        (p) =>
          p.algorithms.includes(f.algorithm) &&
          (!p.purposes || p.purposes.includes(f.purpose)),
      )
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
  for (const finding of report.findings) {
    const { algorithm, library } = finding;
    const lib = "library:" + library;
    if (!assets.has(lib))
      assets.set(lib, { type: "library", "bom-ref": lib, name: library });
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
    if (!deps.has(f.library)) deps.set(f.library, new Set());
    if (f.algorithm)
      deps
        .get(f.library)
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
      ref: "library:" + lib,
      dependsOn: [...ids].sort(),
    })),
  };
}
