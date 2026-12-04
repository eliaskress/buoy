import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import ts from "typescript";
const require = createRequire(import.meta.url);
let bundle;
export function browserBundle() {
  if (bundle) return bundle;
  const compiler = readFileSync(require.resolve("typescript"), "utf8");
  const source = readFileSync(
    new URL("./analyze.mjs", import.meta.url),
    "utf8",
  );
  const result = ts.transpileModule(source, {
    fileName: "analyze.ts",
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
      esModuleInterop: true,
    },
  }).outputText;
  const browser = readFileSync(
    new URL("../web/local-scan.js", import.meta.url),
    "utf8",
  );
  // A closed module scope exposes only the bundled compiler to the adapter.
  bundle =
    compiler +
    '\n;(()=>{const exports={};const require=(id)=>{if(id==="typescript")return ts;throw Error("Unsupported module")};\n' +
    result +
    "\n" +
    browser +
    "\n})();";
  return bundle;
}
