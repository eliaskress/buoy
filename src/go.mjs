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
    SignPSS: "rsa-pss",
    VerifyPSS: "rsa-pss",
  },
  "crypto/ed25519": {
    GenerateKey: "ed25519",
    Sign: "ed25519",
    Verify: "ed25519",
  },
};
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
      !library ||
      at(i + 1) !== "." ||
      at(i + 3) !== "(" ||
      !Object.hasOwn(packages[library], method)
    )
      continue;
    const algorithm = packages[library][method];
    const purpose = /sha|md5/.test(algorithm)
      ? "digest"
      : method === "GenerateKey"
        ? "key generation"
        : method.startsWith("Sign")
          ? "signature"
          : method.startsWith("Verify")
            ? "verification"
            : "cipher construction";
    findings.push({
      file,
      line: tokens[i].line,
      library,
      method,
      purpose,
      algorithm,
      evidence: "explicit static usage",
    });
  }
  return findings;
}
