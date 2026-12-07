import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import Parser from "web-tree-sitter";
import { analyzeMobileTree, mobileGrammars } from "./mobile-rules.mjs";

const grammar = process.argv[2];
if (![...mobileGrammars.values()].includes(grammar)) throw Error("Unsupported mobile grammar.");
const source = readFileSync(0, "utf8");
const resolve = createRequire(import.meta.url).resolve;
await Parser.init();
const parser = new Parser();
try {
  const grammars = grammar === "swift" ? "@repomix/tree-sitter-wasms" : "tree-sitter-wasms";
  parser.setLanguage(await Parser.Language.load(resolve(grammars + "/out/tree-sitter-" + grammar + ".wasm")));
  const tree = parser.parse(source);
  try {
    const rows = analyzeMobileTree(tree, grammar);
    if (rows === null) process.exitCode = 2;
    else process.stdout.write(JSON.stringify(rows));
  } finally {
    tree.delete();
  }
} finally {
  parser.delete();
}
