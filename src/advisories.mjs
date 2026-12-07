import { createHash } from "node:crypto";

import { matchesEvidence } from "./crypto-evidence.mjs";

// Each entry describes evidence that Buoy can observe. Bump the revision for material guidance changes.
const initialCatalog = [
  {
    id: "nist-sha1-transition", revision: 1, title: "Review SHA-1 digest use",
    algorithms: ["sha1", "sha-1"], purposes: ["digest"], priority: "Investigate purpose",
    confidence: "Explicit digest call. The security requirement is unknown.",
    action: "Trace the output to its consumer. Prioritize uses that depend on collision resistance. Record cache validators and compatibility constraints separately.",
    source: "https://www.nist.gov/news-events/news/2022/12/nist-retires-sha-1-cryptographic-algorithm"
  },
  {
    id: "ietf-md5-digest", revision: 1, title: "Review MD5 digest use",
    algorithms: ["md5"], purposes: ["digest"], priority: "Investigate purpose",
    confidence: "Explicit digest call. A cache key and an integrity check can look identical here.",
    action: "Check whether an attacker could influence the input and whether a collision would change a security decision. Assign an owner before changing persistent identifiers.",
    source: "https://www.rfc-editor.org/rfc/rfc6151.html"
  },
  {
    id: "ietf-legacy-tls", revision: 1, title: "Retire a legacy TLS configuration",
    algorithms: ["TLSv1", "TLSv1.1"], purposes: ["configured TLS protocol"], priority: "Review configuration promptly",
    confidence: "An explicit setting permits the protocol. Deployment and negotiation require verification.",
    action: "Identify the deployed configuration, check client compatibility, remove the legacy protocol and verify the effective endpoint.",
    source: "https://www.rfc-editor.org/rfc/rfc8996.html"
  },
  {
    id: "nist-pqc-signatures", revision: 1, title: "Plan public-key signature migration",
    algorithms: ["rsa","rsa-pss","rsa-sha256","rs256","ps256","ec","ecdsa","es256","ed25519","ed448","eddsa"],
    purposes: ["signature","verification","sign","verify"], priority: "Plan migration",
    confidence: "The operation and algorithm identify a signature migration candidate. Protocol and peer support require investigation.",
    action: "Record the signing and verification owners, key lifetime, library support and counterparties. Evaluate ML-DSA support in the protocol before scheduling compatibility tests.",
    source: "https://csrc.nist.gov/pubs/fips/204/final"
  },
  {
    id: "nist-pqc-establishment", revision: 1, title: "Plan key-establishment migration",
    algorithms: ["ecdh","x25519","x448","curve25519-sha256","diffie-hellman-group14-sha256"],
    purposes: ["deriveBits","deriveKey","configured SSH algorithm"], priority: "Plan migration",
    confidence: "A key agreement operation or configuration is visible. Negotiated use and data lifetime require verification.",
    action: "Identify long-lived confidential traffic, peer compatibility and library support. Evaluate a protocol-supported transition incorporating ML-KEM.",
    source: "https://csrc.nist.gov/pubs/fips/203/final"
  }
];

// Retain published revisions so a new Signal workspace can seed the full history.
const revisedPqcCriteria = {
  "nist-pqc-signatures": {
    purposes: ["signature","verification","sign","verify","signature configuration","signature key construction"],
    confidence: "A signature API, configuration or key constructor identifies a migration candidate. Confirm runtime use, protocol and peer support.",
  },
  "nist-pqc-establishment": {
    purposes: ["deriveBits","deriveKey","key agreement","key agreement configuration","configured SSH algorithm"],
    confidence: "A key agreement API or configuration is visible. Runtime use, negotiation and data lifetime require verification.",
  },
};
export const catalog = initialCatalog.map(entry => Object.hasOwn(revisedPqcCriteria, entry.id)
  ? { ...entry, ...revisedPqcCriteria[entry.id], revision: 2 }
  : entry);
export const catalogHistory = [...initialCatalog, ...catalog.filter(entry => entry.revision === 2)];

export function matchAdvisories(report, entries = catalog) {
  if (!Array.isArray(report?.findings)) throw Error("Expected a Buoy inventory with findings.");
  return entries.filter(entry=>entry.status!=="withdrawn").flatMap(({ algorithms, purposes, ...entry }) => {
    const locations = report.findings.filter(f => matchesEvidence(f, algorithms, purposes))
      .map(({ id, file, line, library, method, purpose, algorithm, dependency }) => ({
        id, file, line, library, method, purpose, algorithm, ...(dependency && { dependency }),
      }));
    return locations.length ? [{ ...entry, locations }] : [];
  });
}

export const catalogVersion = entries => createHash("sha256").update(JSON.stringify(entries)).digest("hex");
