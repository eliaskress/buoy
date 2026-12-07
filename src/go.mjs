// Tokenize selectors without executing Go or loading modules. Emit only
// allowlisted package constructors. Skip ambiguous package qualifiers.
const packages = {
  "crypto/sha256": {
    New: "sha256",
    Sum256: "sha256",
    New224: "sha224",
    Sum224: "sha224",
  },
  "crypto/sha512": {
    New: "sha512",
    Sum512: "sha512",
    New384: "sha384",
    Sum384: "sha384",
  },
  "crypto/sha1": { New: "sha1", Sum: "sha1" },
  "crypto/md5": { New: "md5", Sum: "md5" },
  "crypto/aes": { NewCipher: "aes" },
  "crypto/rsa": {
    GenerateKey: "rsa",
    SignPKCS1v15: "rsa",
    VerifyPKCS1v15: "rsa",
    SignPSS: "rsa-pss",
    VerifyPSS: "rsa-pss",
    EncryptOAEP: "rsa-oaep",
    DecryptOAEP: "rsa-oaep",
  },
  "crypto/ecdsa": {
    GenerateKey: "ecdsa",
    Sign: "ecdsa",
    Verify: "ecdsa",
    SignASN1: "ecdsa",
    VerifyASN1: "ecdsa",
  },
  "crypto/ecdh": { P256: "ecdh", P384: "ecdh", P521: "ecdh", X25519: "x25519" },
  "crypto/hmac": { New: "hmac", Equal: null },
  "crypto/rand": { Read: null },
  "crypto/subtle": { ConstantTimeCompare: null },
  "crypto/cipher": { NewGCM: null, NewGCMWithRandomNonce: null },
  "crypto/ed25519": {
    GenerateKey: "ed25519",
    Sign: "ed25519",
    Verify: "ed25519",
  },
};

const purposeByPackage = {
  "crypto/ecdh": () => "key agreement configuration",
  "crypto/hmac": method => method === "New" ? "authentication" : "timing-safe comparison",
  "crypto/rand": () => "random byte generation",
  "crypto/subtle": () => "timing-safe comparison",
};

function purposeFor(library, method, algorithm) {
  if (Object.hasOwn(purposeByPackage, library)) return purposeByPackage[library](method);
  if (/sha|md5/.test(algorithm ?? "")) return "digest";
  if (method === "GenerateKey") return "key generation";
  if (method.startsWith("Sign")) return "signature";
  if (method.startsWith("Verify")) return "verification";
  if (method.startsWith("Encrypt")) return "encryption";
  if (method.startsWith("Decrypt")) return "decryption";
  return "cipher construction";
}

export function analyzeGo(file, source) {
  const tokens = [];
  let line = 1;
  for (const match of source.matchAll(
    /\/\/[^\n]*|\/\*[\s\S]*?\*\/|"(?:\\.|[^"\\])*"|`[^`]*`|'(?:\\.|[^'\\])*'|[\p{L}_][\p{L}\p{N}_]*|:=|\s+|./gu,
  )) {
    const value = match[0];
    if (!/^\s|^\/\/|^\/\*/.test(value)) tokens.push({ value, line });
    line += value.split("\n").length - 1;
  }
  const bindings = new Map();
  const at = (i) => tokens[i]?.value;
  for (let i = 0; i < tokens.length; i++) {
    if (at(i) !== "import") continue;
    const grouped = at(i + 1) === "(";
    let j = i + (grouped ? 2 : 1);
    do {
      if (at(j) === ";") {
        j++;
        continue;
      }
      let alias;
      if (!/^["`]/.test(at(j) ?? "")) alias = at(j++);
      const lib = (at(j++) ?? "").slice(1, -1);
      if (Object.hasOwn(packages, lib) && alias !== "_" && alias !== ".")
        bindings.set(alias ?? lib.split("/").pop(), lib);
    } while (grouped && j < tokens.length && at(j) !== ")");
    i = j - 1;
  }
  // A qualifier used in any non-selector position beyond an import may
  // denote a local binding. Favor lower recall over attributing that symbol.
  for (let i = 0; i < tokens.length; i++) {
    const lib = bindings.get(at(i));
    if (lib && at(i + 1) !== "." && at(i + 1)?.slice(1, -1) !== lib)
      bindings.delete(at(i));
  }
  const findings = [];
  for (let i = 0; i < tokens.length; i++) {
    const library = bindings.get(at(i));
    const method = at(i + 2);
    if (
      !library || at(i - 1) === "." ||
      at(i + 1) !== "." ||
      at(i + 3) !== "(" ||
      !Object.hasOwn(packages[library], method)
    )
      continue;
    const algorithm = packages[library][method];
    findings.push({
      file,
      line: tokens[i].line,
      library,
      method,
      purpose: purposeFor(library, method, algorithm),
      algorithm,
      evidence: algorithm ? "explicit static usage" : "explicit API call",
    });
  }
  return findings;
}
