import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { analyze } from "../src/analyze.mjs";
import { scan } from "../src/inventory.mjs";
import { cbom } from "../src/exports.mjs";
import { normalize } from "../src/store.mjs";
import { validateCbom } from "../src/validate-cbom.mjs";

test("React Native resolves known crypto imports and preserves unknown algorithms", () => {
  const findings = analyze("mobile.tsx", `
    import Quick from 'react-native-quick-crypto';
    import { createHmac as mac } from 'react-native-quick-crypto';
    import { digestStringAsync as digest, CryptoDigestAlgorithm as Algorithms } from 'expo-crypto';
    import * as Expo from 'expo-crypto';
    import { createHash } from 'node:crypto';
    Quick.createHash('sha256');
    mac('sha512', key);
    Expo.digest(Expo.CryptoDigestAlgorithm.SHA384, bytes);
    digest(Algorithms.SHA256, text);
    digest(UserAlgorithms.SHA256, text);
    Expo.aesEncryptAsync(bytes, key);
    Expo.getRandomBytes(32);
    createHash('sha256');
    function unrelated(Quick, Expo) { Quick.createHash('md5'); Expo.digest('SHA-1', bytes); }
    // Expo.digest('MD5', bytes)
  `);
  assert.deepEqual(findings.map(({ library, algorithm, method }) => [library, algorithm, method]), [
    ["react-native-quick-crypto", "sha256", "createHash"],
    ["react-native-quick-crypto", "sha512", "createHmac"],
    ["expo-crypto", "sha-384", "digest"],
    ["expo-crypto", "sha-256", "digestStringAsync"],
    ["expo-crypto", null, "digestStringAsync"],
    ["expo-crypto", "aes-gcm", "aesEncryptAsync"],
    ["expo-crypto", null, "getRandomBytes"],
    ["node:crypto", "sha256", "createHash"],
  ]);
  assert.equal(findings[6].evidence, "explicit API call");
});

test("a mixed mobile repository reports native crypto, packages, and honest parser coverage", t => {
  const root = mkdtempSync(join(tmpdir(), "buoy-mobile-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  function fixture(path, source) {
    const file = join(root, path);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, source);
  }
  fixture("src/App.tsx", `import * as Expo from 'expo-crypto'; Expo.digest(Expo.CryptoDigestAlgorithm.SHA256, bytes);`);
  fixture("package.json", JSON.stringify({ dependencies: { "expo-crypto": "1.0.0", "react-native-quick-crypto": "1.0.0" } }));
  fixture("android/Crypto.kt", `
import javax.crypto.Cipher as NativeCipher
import java.security.KeyStore
fun collect() {
  NativeCipher.getInstance("AES/GCM/NoPadding")
  KeyStore.getInstance("AndroidKeyStore")
  java.security.MessageDigest.getInstance("SHA-256")
  LocalCipher.getInstance("DES")
}
`);
  fixture("android/Token.java", `
import javax.crypto.Mac;
import java.security.KeyPairGenerator;
class Tokens {
  void scan() throws Exception {
    Mac.getInstance("HmacSHA256");
    KeyPairGenerator.getInstance("EC", "AndroidKeyStore");
  }
}
`);
  fixture("ios/Device.swift", `
import CryptoKit
import Security
let digest = SHA256.hash(data: bytes)
let sealed = try AES.GCM.seal(bytes, using: key)
let result = SecRandomCopyBytes(kSecRandomDefault, length, buffer)
`);
  fixture("ios/Shadow.swift", `
import CryptoKit
struct SHA256 { static func hash(data: Data) {} }
let hash = SHA256.hash(data: bytes)
`);
  fixture("ios/Legacy.m", "void fixture(void) {}");
  fixture("ios/Pods/Dependency.swift", "import CryptoKit\nlet x = SHA256.hash(data: bytes)");
  fixture("ios/Broken.swift", "func {");
  const result = scan(root, { explainCoverage: true });
  assert.equal(result.coverage.analyzed, 6);
  assert.equal(result.coverage.unsupported, 1);
  assert.equal(result.coverage.excluded, 1);
  assert.deepEqual(result.coverage.skipped.map(({ file }) => file), ["ios/Broken.swift"]);
  const methods = result.findings.map(({ method }) => method);
  assert.equal(methods.length, 11);
  assert.ok(result.findings.some(f => f.library === "AndroidKeyStore" && f.method === "KeyPairGenerator.getInstance" && f.algorithm === "ec"));
  assert.ok(result.findings.some(f => f.method === "Cipher.getInstance" && f.algorithm === "aes-gcm"));
  assert.ok(result.findings.some(f => f.method === "AES.GCM.seal" && f.algorithm === "aes-gcm"));
  assert.ok(result.findings.every(f => f.algorithm !== "des"));
  assert.ok(validateCbom(cbom(result)));
  assert.throws(() => normalize(result), /complete Buoy inventory/);
  rmSync(join(root, "ios/Broken.swift"));
  const clean = scan(root);
  assert.deepEqual(normalize(clean), clean);
});
