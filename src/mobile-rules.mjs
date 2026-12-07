export const mobileGrammars = new Map([[".java", "java"], [".kt", "kotlin"], [".swift", "swift"]]);

export function mobileGrammar(file) {
  return mobileGrammars.get(/\.[^.\/]+$/.exec(file)?.[0].toLowerCase());
}

const jca = new Map([
  ["java.security.MessageDigest", "digest"],
  ["javax.crypto.Mac", "authentication"],
  ["java.security.Signature", "signature configuration"],
  ["javax.crypto.KeyAgreement", "key agreement configuration"],
  ["javax.crypto.SecretKeyFactory", "key derivation configuration"],
  ["javax.crypto.Cipher", "cipher configuration"],
  ["javax.crypto.KeyGenerator", "key generation"],
  ["java.security.KeyPairGenerator", "key generation"],
  ["java.security.KeyStore", "key storage"],
  ["java.security.SecureRandom", "randomness configuration"],
]);
const jcaAlgorithms = new Set([
  "md5", "sha-1", "sha-224", "sha-256", "sha-384", "sha-512",
  "hmacsha1", "hmacsha256", "hmacsha384", "hmacsha512",
  "sha1withrsa", "sha224withrsa", "sha256withrsa", "sha384withrsa", "sha512withrsa",
  "sha256withecdsa", "sha384withecdsa", "sha512withecdsa",
  "des", "desede", "rsa", "ec", "ed25519", "ecdh", "x25519", "x448",
  "aes", "chacha20-poly1305", "pbkdf2withhmacsha256", "pbkdf2withhmacsha512",
  "drbg", "sha1prng", "nativeprng",
]);
const cipherTransformations = new Map([
  ["aes/gcm/nopadding", "aes-gcm"],
  ["aes/ecb/nopadding", "aes-ecb"],
  ["aes/ecb/pkcs5padding", "aes-ecb"],
  ["aes/ecb/pkcs7padding", "aes-ecb"],
  ["aes/cbc/pkcs5padding", "aes-cbc"],
  ["aes/cbc/pkcs7padding", "aes-cbc"],
]);
const swiftRules = new Map([
  ["Insecure.MD5.hash", ["digest", "md5"]],
  ["Insecure.SHA1.hash", ["digest", "sha-1"]],
  ["SHA256.hash", ["digest", "sha-256"]],
  ["SHA384.hash", ["digest", "sha-384"]],
  ["SHA512.hash", ["digest", "sha-512"]],
  ["AES.GCM.seal", ["encryption", "aes-gcm"]],
  ["AES.GCM.open", ["decryption", "aes-gcm"]],
  ["ChaChaPoly.seal", ["encryption", "chacha20-poly1305"]],
  ["ChaChaPoly.open", ["decryption", "chacha20-poly1305"]],
  ["P256.Signing.PrivateKey", ["key construction", "ecdsa"]],
  ["P384.Signing.PrivateKey", ["key construction", "ecdsa"]],
  ["P521.Signing.PrivateKey", ["key construction", "ecdsa"]],
  ["Curve25519.Signing.PrivateKey", ["key construction", "ed25519"]],
  ["Curve25519.KeyAgreement.PrivateKey", ["key construction", "x25519"]],
  ["P256.KeyAgreement.PrivateKey", ["key construction", "ecdh"]],
  ["P384.KeyAgreement.PrivateKey", ["key construction", "ecdh"]],
  ["P521.KeyAgreement.PrivateKey", ["key construction", "ecdh"]],
]);
const security = new Map([
  ["SecRandomCopyBytes", "random byte generation"],
  ["SecKeyCreateRandomKey", "key generation"],
  ["SecKeyCreateSignature", "signature"],
  ["SecKeyVerifySignature", "verification"],
  ["SecKeyCreateEncryptedData", "encryption"],
  ["SecKeyCreateDecryptedData", "decryption"],
  ["SecKeyCopyKeyExchangeResult", "key agreement"],
  ["SecItemAdd", "keychain item storage"],
  ["SecItemCopyMatching", "keychain item lookup"],
  ["SecItemUpdate", "keychain item update"],
  ["SecItemDelete", "keychain item deletion"],
]);
const secKeyAlgorithms = [
  [/^rsaSignature(?:Message|Digest)PKCS1v15SHA(?:1|224|256|384|512)$/, "signature", "rsa"],
  [/^rsaSignature(?:Message|Digest)PSSSHA(?:1|224|256|384|512)$/, "signature", "rsa-pss"],
  [/^ecdsaSignature(?:Message|Digest)X962SHA(?:1|224|256|384|512)$/, "signature", "ecdsa"],
  [/^rsaEncryptionOAEPSHA(?:1|224|256|384|512)$/, "encryption", "rsa-oaep"],
  [/^ecdhKeyExchange(?:Standard|Cofactor)(?:X963SHA(?:1|224|256|384|512))?$/, "key agreement", "ecdh"],
];

function walk(root, visit) {
  const pending = [root];
  while (pending.length) {
    const node = pending.pop();
    visit(node);
    for (let index = node.namedChildCount - 1; index >= 0; index--) pending.push(node.namedChild(index));
  }
}

const byType = (node, type) => node.namedChildren.find(child => child.type === type);
const identifierTypes = new Set(["identifier", "type_identifier", "simple_identifier"]);
export function analyzeMobileTree(tree, grammar) {
  if (tree.rootNode.hasError()) return null;
  const imports = new Map();
  const shadowed = new Set();
  const modules = new Set();
  walk(tree.rootNode, node => {
    if (node.type === "import_declaration" || node.type === "import_header") {
      const match = /^import\s+([A-Za-z_][\w.]*)\s*(?:as\s+(\w+))?\s*;?$/.exec(node.text);
      if (!match) return;
      const [, path, alias] = match;
      if (!alias) modules.add(path);
      const local = alias ?? path.split(".").at(-1);
      imports.set(local, imports.has(local) ? null : path);
    } else if (/^(?:class_declaration|class_parameter|enum_declaration|interface_declaration|object_declaration|type_alias|typealias_declaration|local_variable_declaration|variable_declarator|variable_declaration|formal_parameter|parameter|property_declaration|function_declaration|lambda_parameter|catch_formal_parameter)$/.test(node.type)) {
      const declaration = node.childForFieldName("name") ?? node.childForFieldName("bound_identifier") ??
        node.namedChildren.find(child => identifierTypes.has(child.type) || child.type === "pattern");
      const name = declaration?.childForFieldName("bound_identifier") ?? declaration;
      if (name && identifierTypes.has(name.type)) shadowed.add(name.text);
    }
  });
  const rows = [];
  const add = (node, library, method, purpose, algorithm = null, evidence = "explicit API call") => {
    rows.push({ line: node.startPosition.row + 1, library, method, purpose, algorithm, evidence });
  };

  walk(tree.rootNode, node => {
    if (grammar === "swift") {
      if (node.type !== "call_expression") return;
      const receiver = node.namedChild(0)?.text.replace(/\s+/g, "");
      if (!receiver) return;
      const [scope, next] = receiver.split(".");
      if (shadowed.has(scope) || (scope === "CryptoKit" && shadowed.has(next))) return;
      if (modules.has("CryptoKit")) {
        const method = receiver.replace(/^CryptoKit\./, "");
        const rule = swiftRules.get(method);
        if (rule) add(node, "CryptoKit", method, ...rule, "explicit static usage");
      }
      const method = receiver.replace(/^Security\./, "");
      if (modules.has("Security") && security.has(method) && !shadowed.has(method)) {
        const purpose = security.get(method);
        const args = byType(byType(node, "call_suffix") ?? node, "value_arguments");
        const value = args?.namedChild(1)?.childForFieldName("value")?.text;
        const literal = /^(?:SecKeyAlgorithm)?\.(\w+)$/.exec(value ?? "");
        const operation = purpose === "verification" ? "signature" : purpose === "decryption" ? "encryption" : purpose;
        const rule = literal && (!value.startsWith("SecKeyAlgorithm.") || !shadowed.has("SecKeyAlgorithm"))
          ? secKeyAlgorithms.find(([pattern, use]) => use === operation && pattern.test(literal[1]))
          : null;
        add(node, "Security", method, purpose, rule?.[2] ?? null, rule ? "explicit static usage" : "explicit API call");
      }
      return;
    }

    let receiver, method, argument, provider;
    if (grammar === "java" && node.type === "method_invocation") {
      receiver = node.childForFieldName("object")?.text;
      method = node.childForFieldName("name")?.text;
      [argument, provider] = node.childForFieldName("arguments")?.namedChildren ?? [];
    } else if (grammar === "kotlin" && node.type === "call_expression") {
      const target = node.namedChild(0);
      if (target?.type !== "navigation_expression" || !target.text.endsWith(".getInstance")) return;
      receiver = target.text.slice(0, -".getInstance".length);
      method = "getInstance";
      const args = byType(byType(node, "call_suffix") ?? node, "value_arguments")?.namedChildren ?? [];
      if (args.some(arg => arg.namedChildCount !== 1)) return;
      [argument, provider] = args.map(arg => arg.namedChild(0));
    }
    if (!receiver || method !== "getInstance" || shadowed.has(receiver.split(".")[0])) return;
    const imported = jca.has(receiver) ? receiver : imports.get(receiver);
    if (!jca.has(imported)) return;
    const text = argument?.type === "string_literal" ? /^"([A-Za-z0-9/-]+)"$/.exec(argument.text)?.[1] : undefined;
    if (imported === "java.security.KeyStore") {
      if (text === "AndroidKeyStore") add(node, "AndroidKeyStore", "KeyStore.getInstance", "key storage", null, "explicit provider");
      return;
    }
    const normalized = text?.toLowerCase();
    const algorithm = (imported === "javax.crypto.Cipher" ? cipherTransformations.get(normalized) : undefined) ??
      (jcaAlgorithms.has(normalized) ? normalized : null);
    const library = provider?.type === "string_literal" && provider.text === '"AndroidKeyStore"' ? "AndroidKeyStore" : "JCA/JCE";
    add(node, library, imported.split(".").at(-1) + ".getInstance", jca.get(imported), algorithm,
      algorithm ? "explicit static usage" : "unresolved algorithm");
  });
  return rows;
}
