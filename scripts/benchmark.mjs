import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scan } from "../src/inventory.mjs";
const cases = [
  ["a.js", "import c from 'crypto'; c.createHash('sha512')", ["sha512"]],
  [
    "b.ts",
    "import {createCipheriv as cipher} from 'crypto'; cipher('aes-256-gcm',key,iv)",
    ["aes-256-gcm"],
  ],
  ["c.ts", "import c from 'crypto'; c.createHash(algorithm)", [null]],
  [
    "d.js",
    "const {createSign} = require('crypto'); createSign('RSA-SHA256')",
    ["rsa-sha256"],
  ],
  ["e.js", "console.log(\"crypto.createHash('md5')\")", []],
  [
    "f.ts",
    "import * as c from 'crypto'; function run(c){c.createHash('sha1')}",
    [],
  ],
  ["g.py", "from hashlib import sha256 as digest\ndigest(blob)", ["sha256"]],
  ["h.py", 'import hmac as h\nh.new(key,msg,digestmod="sha512")', ["sha512"]],
  ["i.py", 'import hashlib as h\n# h.md5(x)\nprint("h.sha1(x)")', []],
  [
    "j.py",
    'import hashlib as h\ndef wrapped(h):\n    return h.sha256(b"data")',
    [],
  ],
  [
    "k.go",
    'package x\nimport h "crypto/sha256"\nfunc Read(){h.Sum256(b)}',
    ["sha256"],
  ],
  [
    "l.go",
    'package x\nimport "crypto/ed25519"\nfunc Read(){ed25519.Sign(k,msg)}',
    ["ed25519"],
  ],
  ["m.go", "package x\nfunc Read(){other.Sum256(b)}", []],
  ["n.go", 'package x\nimport "crypto/md5"\n// md5.New()\n', []],
  ["server.conf", "ssl_protocols TLSv1.3;", ["TLSv1.3"]],
  ["ssh_config", "# KexAlgorithms curve25519-sha256", []],
];
const root = mkdtempSync(join(tmpdir(), "buoy-benchmark-"));
try {
  for (const [file, text] of cases) writeFileSync(join(root, file), text);
  const start = performance.now(),
    inventory = scan(root),
    durationMs = Math.round(performance.now() - start);
  let tp = 0,
    fp = 0,
    fn = 0,
    incorrectNegativeFiles = 0;
  for (const [file, , expected] of cases) {
    const observed = inventory.findings
      .filter((f) => f.file === file)
      .map((f) => f.algorithm);
    if (!expected.length && observed.length) incorrectNegativeFiles++;
    for (const label of expected) {
      const idx = observed.indexOf(label);
      if (idx < 0) fn++;
      else {
        tp++;
        observed.splice(idx, 1);
      }
    }
    fp += observed.length;
  }
  const negativeFiles = cases.filter((c) => !c[2].length).length;
  console.log(
    JSON.stringify(
      {
        scope: "Authored regression fixtures",
        files: cases.length,
        expectedObservations: tp + fn,
        truePositives: tp,
        falsePositives: fp,
        falseNegatives: fn,
        precision: tp / (tp + fp),
        recall: tp / (tp + fn),
        negativeFileFalsePositiveRate: incorrectNegativeFiles / negativeFiles,
        coverage: inventory.coverage,
        durationMs,
      },
      null,
      2,
    ),
  );
  if (fn || fp || inventory.coverage.skipped.length) process.exitCode = 1;
} finally {
  rmSync(root, { recursive: true, force: true });
}
