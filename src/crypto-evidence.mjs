function matchingEvidence(finding) {
  const { algorithm, purpose, library, method } = finding;
  if (purpose === "signature configuration" && (library === "JCA/JCE" || library === "AndroidKeyStore")) {
    const family = /^sha(?:1|224|256|384|512)with(rsa|ecdsa)$/.exec(algorithm ?? "")?.[1];
    if (family) return { algorithm: family, purpose };
  }
  if (library === "CryptoKit" && purpose === "key construction") {
    if (method?.includes(".Signing.")) return { algorithm, purpose: "signature key construction" };
    if (method?.includes(".KeyAgreement.")) return { algorithm, purpose: "key agreement configuration" };
  }
  return finding;
}

export function matchesEvidence(finding, algorithms, purposes) {
  const matches = evidence => algorithms.includes(evidence.algorithm) &&
    (!purposes || purposes.includes(evidence.purpose));
  return matches(finding) || matches(matchingEvidence(finding));
}
