import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import ts from "typescript";
import { mobileGrammars } from "./mobile-rules.mjs";
const require = createRequire(import.meta.url);
let bundle;
function compile(name) {
  const source = readFileSync(new URL("./" + name + ".mjs", import.meta.url), "utf8");
  return ts.transpileModule(source, {
    fileName: name + ".ts",
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
      esModuleInterop: true,
    },
  }).outputText;
}

export function browserBundle() {
  if (bundle) return bundle;
  const compiler = readFileSync(require.resolve("typescript"), "utf8");
  const wasm = { runtime: readFileSync(require.resolve("web-tree-sitter/tree-sitter.wasm")).toString("base64") };
  for (const grammar of mobileGrammars.values()) {
    const packageName = grammar === "swift" ? "@repomix/tree-sitter-wasms" : "tree-sitter-wasms";
    wasm[grammar] = readFileSync(require.resolve(packageName + "/out/tree-sitter-" + grammar + ".wasm")).toString("base64");
  }
  const runtime = readFileSync(require.resolve("web-tree-sitter"), "utf8");
  const browser = readFileSync(
    new URL("../web/local-scan.js", import.meta.url),
    "utf8",
  );
  // A closed module scope exposes only the bundled compiler to the adapter.
  bundle =
    compiler +
    '\n;(()=>{const exports={};const require=(id)=>{if(id==="typescript")return ts;throw Error("Unsupported module")};\n' +
    compile("analyze") +
    "\n" +
    compile("go") +
    "\n" +
    compile("mobile-rules") +
    "\nconst TreeSitter = (()=>{const exports=undefined;" + runtime + "\nreturn TreeSitter;})();\n" +
    "const nativeWasm=" + JSON.stringify(wasm) + ";\n" +
    readFileSync(new URL("../web/browser-adapters.js", import.meta.url), "utf8") +
    "\n" +
    browser +
    "\n})();";
  return bundle;
}

const pythonRuntimeAssets = new Set(["pyodide.mjs", "pyodide.asm.mjs", "pyodide.asm.wasm", "python_stdlib.zip", "pyodide-lock.json"]);
export const pythonAssetNames = [...pythonRuntimeAssets, "python-worker.mjs", "python-source.mjs"];

export function pythonAsset(name) {
  if (pythonRuntimeAssets.has(name)) return readFileSync(require.resolve("pyodide/" + name));
  if (name === "python-worker.mjs") return readFileSync(new URL("../web/python-worker.mjs", import.meta.url));
  if (name === "python-source.mjs") {
    const source = readFileSync(new URL("./python_adapter.py", import.meta.url), "utf8");
    return "export default " + JSON.stringify(source) + ";\n";
  }
  return null;
}
