import { catalog, matchAdvisories } from "./advisories.mjs";

function classify(f) {
  const a = (f.algorithm ?? "").toLowerCase();
  if (
    /^(x25519mlkem768|secp256r1mlkem768|secp384r1mlkem1024)$/.test(a) &&
    f.purpose === "configured TLS group"
  )
    return "explicit hybrid group";
  if (/^(ml-kem-(512|768|1024)|ml-dsa-(44|65|87))$/.test(a))
    return "standardized post-quantum primitive";
  if (
    a === "rsa-oaep" &&
    /^(encrypt|decrypt|encryption|decryption|wrapKey|unwrapKey)$/.test(
      f.purpose,
    )
  )
    return "classical public-key encryption";
  const ids = matchAdvisories(
    { findings: [f] },
    catalog.filter((a) => a.id.startsWith("nist-pqc")),
  ).map((a) => a.id);
  if (ids.includes("nist-pqc-signatures")) return "classical signature";
  if (ids.includes("nist-pqc-establishment")) return "classical key agreement";
  if (/^(?:sha-?(?:1|224|256|384|512)|sha3[_-](?:256|512)|md5|aes(?:-[a-z0-9-]+)?|chacha20(?:-poly1305)?|hmac(?:sha(?:1|256|384|512))?|hs256)$/.test(a))
    return "symmetric or digest evidence";
  return "needs context";
}
export function readiness(report) {
  if (!Array.isArray(report?.findings) || !report.coverage)
    throw Error("Expected a Buoy inventory with coverage.");
  const groups = {};
  for (const f of report.findings) (groups[classify(f)] ??= []).push(f);
  return {
    version: 1,
    adapter: report.adapter,
    coverage: report.coverage,
    groups,
    interpretation:
      "Static observations only. Confirm protocol, runtime use, peer support and retention requirements. Unsupported and skipped files remain unassessed.",
    sources: catalog
      .filter((a) => a.id.startsWith("nist-pqc"))
      .map((a) => a.source),
  };
}
