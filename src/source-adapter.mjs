import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { analyze } from "./analyze.mjs";
import { analyzeGo } from "./go.mjs";
import { mobileGrammar } from "./mobile-rules.mjs";

export const isScript = file => /\.[cm]?[jt]sx?$/i.test(file);
export const isSource = file => isScript(file) || /\.(?:py|go)$/.test(file) || Boolean(mobileGrammar(file));

const mobileParser = fileURLToPath(new URL("./mobile-adapter.mjs", import.meta.url));
const pythonParser = fileURLToPath(new URL("./python_adapter.py", import.meta.url));

function parseInChild(file, source, command, args) {
  const result = spawnSync(command, args, {
    input: source,
    encoding: "utf8",
    timeout: 5000,
    maxBuffer: 4 * 1024 * 1024,
  });
  if (result.status !== 0) return null;
  try {
    return JSON.parse(result.stdout).map(finding => ({ file, ...finding }));
  } catch {
    return null;
  }
}

export function analyzeSource(file, source) {
  if (source.includes("\0") && (!isScript(file) || source.includes("\uFFFD"))) {
    return { findings: null, reason: "binary source" };
  }
  if (file.endsWith(".py")) {
    return {
      findings: parseInChild(file, source, "python3", ["-I", "-S", pythonParser]),
      reason: "Python parser unavailable or failed",
    };
  }
  const grammar = mobileGrammar(file);
  if (grammar) {
    // Keep large grammars on the baseline WASM compiler in an isolated process.
    return {
      findings: parseInChild(file, source, process.execPath, ["--liftoff-only", mobileParser, grammar]),
      reason: grammar + " parser unavailable, timed out or could not parse source",
    };
  }
  return {
    findings: file.endsWith(".go") ? analyzeGo(file, source) : analyze(file, source),
    reason: "syntax error",
  };
}
