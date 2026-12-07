import ts from "typescript";

const rules = new Map([
  ["createHash", "digest"],
  ["createHmac", "authentication"],
  ["createCipheriv", "encryption"],
  ["createDecipheriv", "decryption"],
  ["createSign", "signature"],
  ["createVerify", "verification"],
  ["generateKeyPair", "key generation"],
  ["generateKeyPairSync", "key generation"],
]);
const operations = new Map([
  ["randomBytes", "random byte generation"],
  ["timingSafeEqual", "timing-safe comparison"],
]);
const expoOperations = new Map([
  ["getRandomBytes", "random byte generation"],
  ["getRandomBytesAsync", "random byte generation"],
  ["getRandomValues", "random byte generation"],
  ["randomUUID", "random byte generation"],
]);
const expoDigests = new Map([
  ["MD5", "md5"], ["SHA1", "sha-1"], ["SHA256", "sha-256"],
  ["SHA384", "sha-384"], ["SHA512", "sha-512"],
]);
const algorithms = new Set([
  "sha1",
  "sha224",
  "sha256",
  "sha384",
  "sha512",
  "md5",
  "sha3-256",
  "sha3-512",
  "aes-128-gcm",
  "aes-256-gcm",
  "aes-256-cbc",
  "aes-128-cbc",
  "aes-128-ecb",
  "aes-192-ecb",
  "aes-256-ecb",
  "chacha20-poly1305",
  "sha-1",
  "sha-256",
  "sha-384",
  "sha-512",
  "aes-gcm",
  "aes-cbc",
  "aes-kw",
  "rsa-oaep",
  "ecdsa",
  "ecdh",
  "hmac",
  "pbkdf2",
  "hkdf",
  "rs256",
  "es256",
  "hs256",
  "ps256",
  "eddsa",
  "rsa",
  "rsa-pss",
  "ec",
  "ed25519",
  "ed448",
  "x25519",
  "x448",
  "rsa-sha256",
  "ml-kem-512", "ml-kem-768", "ml-kem-1024",
  "ml-dsa-44", "ml-dsa-65", "ml-dsa-87",
]);
const cryptoModule = (node) =>
  node &&
  ts.isStringLiteral(node) &&
  [
    "crypto",
    "node:crypto",
    "react-native-quick-crypto",
    "expo-crypto",
    "crypto-js",
    "node-forge",
    "jsonwebtoken",
    "jose",
  ].includes(node.text);

export function analyze(file, source) {
  // The compiler binds local symbols. The host exposes only this source and
  // cannot load repository configuration, plugins, imports or dependencies.
  const tree = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true);
  if (tree.parseDiagnostics.length) return null;
  const options = { allowJs: true, noLib: true, noResolve: true, types: [] };
  const host = {
    getCurrentDirectory: () => "/",
    getCanonicalFileName: (name) => name,
    useCaseSensitiveFileNames: () => true,
    getDefaultLibFileName: () => "lib.d.ts",
    getNewLine: () => "\n",
    writeFile: () => {},
  };
  host.getSourceFile = (name) => (name === file ? tree : undefined);
  host.fileExists = (name) => name === file;
  host.readFile = (name) => (name === file ? source : undefined);
  host.directoryExists = () => false;
  const program = ts.createProgram([file], options, host);
  const checker = program.getTypeChecker();
  const bindings = new Map();
  const findings = [];

  function bind(name, method, library) {
    const symbol = checker.getSymbolAtLocation(name);
    if (symbol)
      bindings.set(symbol, {
        library: library === "crypto" ? "node:crypto" : library,
        method: method === "*" ? "" : method,
      });
  }
  const mutableImports = new Set();
  for (const statement of tree.statements) {
    if (
      ts.isImportDeclaration(statement) &&
      cryptoModule(statement.moduleSpecifier)
    ) {
      const clause = statement.importClause;
      if (!clause || clause.isTypeOnly) continue;
      if (clause.name) bind(clause.name, "*", statement.moduleSpecifier.text);
      const names = clause.namedBindings;
      if (names && ts.isNamespaceImport(names))
        bind(names.name, "*", statement.moduleSpecifier.text);
      if (names && ts.isNamedImports(names)) {
        for (const spec of names.elements) {
          if (!spec.isTypeOnly)
            bind(
              spec.name,
              (spec.propertyName ?? spec.name).text,
              statement.moduleSpecifier.text,
            );
        }
      }
    }
    if (!ts.isVariableStatement(statement)) continue;
    const mutable = !(statement.declarationList.flags & ts.NodeFlags.Const);
    for (const decl of statement.declarationList.declarations) {
      const call = decl.initializer;
      if (
        !call ||
        !ts.isCallExpression(call) ||
        !ts.isIdentifier(call.expression) ||
        call.expression.text !== "require" ||
        checker.getSymbolAtLocation(call.expression)?.declarations?.length ||
        call.arguments.length !== 1 ||
        !cryptoModule(call.arguments[0])
      )
        continue;
      if (ts.isIdentifier(decl.name)) {
        bind(decl.name, "*", call.arguments[0].text);
        if (mutable) mutableImports.add(checker.getSymbolAtLocation(decl.name));
      }
      if (mutable) continue;
      if (ts.isObjectBindingPattern(decl.name)) {
        for (const element of decl.name.elements) {
          if (ts.isIdentifier(element.name) && !element.dotDotDotToken)
            bind(
              element.name,
              (element.propertyName ?? element.name).text,
              call.arguments[0].text,
            );
        }
      }
    }
  }
  // Accept a legacy namespace binding only when every use directly calls a member.
  // Assignments, escapes, destructuring and redeclarations invalidate it everywhere.
  function verifyMutable(node) {
    if (ts.isIdentifier(node)) {
      const symbol = checker.getSymbolAtLocation(node);
      if (mutableImports.has(symbol) && symbol) {
        const parent = node.parent;
        const declaration = symbol.declarations?.length === 1 && symbol.declarations[0].name === node;
        const memberCall = ts.isPropertyAccessExpression(parent) && parent.expression === node &&
          ts.isCallExpression(parent.parent) && parent.parent.expression === parent;
        if (!declaration && !memberCall) bindings.delete(symbol);
      }
    }
    ts.forEachChild(node, verifyMutable);
  }
  if (mutableImports.size) verifyMutable(tree);
  function literal(node) {
    if (!node) return null;
    if (ts.isIdentifier(node)) {
      const decl = checker.getSymbolAtLocation(node)?.valueDeclaration;
      if (
        decl &&
        ts.isVariableDeclaration(decl) &&
        decl.parent.flags & ts.NodeFlags.Const
      )
        node = decl.initializer;
    }
    return node && ts.isStringLiteralLike(node)
      ? node.text.toLowerCase()
      : null;
  }
  function property(node, key) {
    if (!node || !ts.isObjectLiteralExpression(node)) return null;
    return node.properties.find(
      (p) => ts.isPropertyAssignment(p) && p.name.text === key,
    )?.initializer;
  }
  function expoDigest(node) {
    if (!node || !ts.isPropertyAccessExpression(node)) return literal(node);
    const parent = node.expression;
    const root = ts.isPropertyAccessExpression(parent) ? parent.expression : parent;
    const binding = bindings.get(checker.getSymbolAtLocation(root));
    if (binding?.library !== "expo-crypto") return null;
    const isEnum = binding.method === "CryptoDigestAlgorithm" && parent === root ||
      !binding.method && parent !== root && parent.name.text === "CryptoDigestAlgorithm";
    return isEnum ? expoDigests.get(node.name.text) : null;
  }
  function visit(node) {
    if (ts.isCallExpression(node)) {
      let base = node.expression;
      const parts = [];
      while (ts.isPropertyAccessExpression(base)) {
        parts.unshift(base.name.text);
        base = base.expression;
      }
      const symbol = checker.getSymbolAtLocation(base);
      const binding = bindings.get(symbol);
      let library = binding?.library;
      if (binding?.method) parts.unshift(binding.method);
      if (!library && ts.isIdentifier(base) && !symbol?.declarations?.length) {
        if (base.text === "globalThis" && parts[0] === "crypto") parts.shift();
        else if (base.text !== "crypto") parts.length = 0;
        if (parts[0] === "subtle") library = "Web Crypto";
      }
      if (library === "node:crypto" && parts[0] === "webcrypto") {
        parts.shift();
        library = "Web Crypto";
      }
      const method = parts.join(".");
      let purpose, algorithm;
      const arg = node.arguments[0];
      const nodeStyle = library === "node:crypto" || library === "react-native-quick-crypto";
      let explicitOperation = false;
      if (nodeStyle && operations.has(method)) {
        purpose = operations.get(method);
        explicitOperation = true;
      } else if (nodeStyle && rules.has(method)) {
        purpose = rules.get(method);
        algorithm = literal(arg);
      } else if (library === "expo-crypto") {
        if (method === "digest" || method === "digestStringAsync") {
          purpose = "digest";
          algorithm = expoDigest(arg);
        } else if (method === "aesEncryptAsync" || method === "aesDecryptAsync") {
          purpose = method === "aesEncryptAsync" ? "encryption" : "decryption";
          algorithm = "aes-gcm";
        } else if (expoOperations.has(method)) {
          purpose = expoOperations.get(method);
          explicitOperation = true;
        }
      } else if (
        library === "Web Crypto" &&
        /^subtle\.(digest|encrypt|decrypt|sign|verify|generateKey|deriveBits|deriveKey)$/.test(
          method,
        )
      ) {
        purpose = parts[1];
        algorithm = literal(arg) ?? literal(property(arg, "name"));
        if (purpose === "encrypt") purpose = "encryption";
        if (purpose === "decrypt") purpose = "decryption";
      } else if (
        library === "crypto-js" &&
        /^(MD5|SHA1|SHA256|SHA384|SHA512)$/.test(method)
      ) {
        purpose = "digest";
        algorithm = method.toLowerCase();
      } else if (
        library === "node-forge" &&
        /^md\.(md5|sha1|sha256|sha384|sha512)\.create$/.test(method)
      ) {
        purpose = "digest";
        algorithm = parts[1];
      } else if (library === "jsonwebtoken" && method === "sign") {
        purpose = "signature";
        algorithm = literal(property(node.arguments[2], "algorithm"));
      } else if (library === "jose" && method === "generateKeyPair") {
        purpose = "key generation";
        algorithm = literal(arg);
      }
      if (purpose) {
        if (!algorithms.has(algorithm)) algorithm = null;
        const line =
          tree.getLineAndCharacterOfPosition(node.getStart(tree)).line + 1;
        findings.push({
          file,
          line,
          library,
          method,
          purpose,
          algorithm,
          evidence: algorithm
            ? "explicit static usage"
            : explicitOperation
              ? "explicit API call"
              : "unresolved algorithm",
        });
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(tree);
  return findings;
}
