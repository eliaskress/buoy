import { analyzeSource, isSource } from "./source-adapter.mjs";
import { execFileSync } from "node:child_process";
import ts from "typescript";

const functions = ts.isFunctionLike;
const strictHex = new Set([
  "/^[0-9a-f]{64}$/i", "/^[a-f0-9]{64}$/i",
  "/^[0-9a-fA-F]{64}$/", "/^[a-fA-F0-9]{64}$/",
  "/^[A-Fa-f0-9]{64}$/", "/^[0-9A-Fa-f]{64}$/",
]);

function rejectsInvalid(condition, variable) {
  if (ts.isParenthesizedExpression(condition)) return rejectsInvalid(condition.expression, variable);
  if (ts.isBinaryExpression(condition) && condition.operatorToken.kind === ts.SyntaxKind.BarBarToken)
    return rejectsInvalid(condition.left, variable) || rejectsInvalid(condition.right, variable);
  if (!ts.isPrefixUnaryExpression(condition) || condition.operator !== ts.SyntaxKind.ExclamationToken) return false;
  const test = condition.operand;
  return ts.isCallExpression(test) && ts.isPropertyAccessExpression(test.expression) &&
    test.expression.name.text === "test" && strictHex.has(test.expression.expression.getText()) &&
    test.arguments.length === 1 && ts.isIdentifier(test.arguments[0]) && test.arguments[0].text === variable;
}

function exits(statement) {
  if (ts.isBlock(statement)) return statement.statements.some(exits);
  return ts.isThrowStatement(statement) || ts.isReturnStatement(statement);
}

function keySites(source, file) {
  const tree = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true);
  const sites = new Map();
  function visit(node) {
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) &&
        node.expression.expression.getText() === "Buffer" && node.expression.name.text === "from" &&
        node.arguments.length === 2 && ts.isIdentifier(node.arguments[0]) &&
        ts.isStringLiteral(node.arguments[1]) && node.arguments[1].text === "hex") {
      const variable = node.arguments[0].text;
      let scope = node.parent;
      while (scope && !functions(scope)) scope = scope.parent;
      const owner = scope?.name?.getText() ?? scope?.parent?.name?.getText();
      if (owner && /key/i.test(variable + " " + owner) && scope.body && ts.isBlock(scope.body)) {
        const guarded = scope.body.statements.some(s => s.end <= node.getStart() &&
          ts.isIfStatement(s) && exits(s.thenStatement) && rejectsInvalid(s.expression, variable));
        const group = sites.get(owner) ?? [];
        group.push({ guarded, line: tree.getLineAndCharacterOfPosition(node.getStart()).line + 1 });
        sites.set(owner, group);
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(tree);
  return sites;
}

export function compareKeys(before, after, file) {
  const old = keySites(before, file);
  const findings = [];
  for (const [owner, sites] of keySites(after, file)) {
    const previous = old.get(owner);
    if (!previous || !previous.every(site => site.guarded)) continue;
    for (const site of sites.filter(site => !site.guarded)) findings.push({ file, line: site.line, owner });
  }
  return findings;
}

export function checkPr(base, head, cwd = process.cwd()) {
  if (![base, head].every(s => typeof s === "string" && /^[0-9a-f]{40}$/.test(s))) throw Error("Two full commit SHAs required.");
  const git = (...args) => execFileSync("git", args, { cwd, encoding: "utf8", timeout: 30000, maxBuffer: 32 * 1024 * 1024 });
  const ancestor = git("merge-base", base, head).trim();
  const changes = git("diff", "--no-ext-diff", "--name-status", "-z", "-M", "--diff-filter=MR", ancestor, head, "--").split("\0");
  const findings = [];
  for (let i = 0; i < changes.length - 1;) {
    const status = changes[i++];
    const previous = changes[i++];
    const file = status.startsWith("R") ? changes[i++] : previous;
    if (!/\.[cm]?[jt]sx?$/i.test(file)) continue;
    findings.push(...compareKeys(git("show", ancestor + ":" + previous), git("show", head + ":" + file), file));
  }
  return findings;
}

// Read blobs directly. A fork's scripts, checkout filters and config are never run.
export function inventoryChanges(base,head,cwd=process.cwd()){
  if(![base,head].every(s=>/^[0-9a-f]{40}$/.test(s))) throw Error("Two full commit SHAs required.");
  const git=(...args)=>execFileSync("git",args,{cwd,encoding:"utf8",timeout:30000,maxBuffer:16*1024*1024});
  const ancestor=git("merge-base",base,head).trim();
  const changes=git("diff","--no-ext-diff","--name-status","-z","-M",ancestor,head,"--").split("\0");
  const added=[],removed=[],skipped=[];
  const read=(sha,path)=>{
    const record=git("--literal-pathspecs","ls-tree","-z",sha,"--",path);
    if(!record) return [];
    const match=/^100(?:644|755) blob ([0-9a-f]{40})\t/.exec(record);
    if(!match || Number(git("cat-file","-s",match[1]))>1024*1024) return null;
    return analyzeSource(path, git("cat-file", "blob", match[1])).findings;
  };
  function subtract(first,second){
    const key=f=>JSON.stringify([f.library,f.method,f.purpose,f.algorithm]);
    const counts=new Map();
    for(const f of second) counts.set(key(f),(counts.get(key(f))??0)+1);
    return first.filter(f=>{const k=key(f),n=counts.get(k)??0;if(!n)return true;counts.set(k,n-1);return false;});
  }
  for(let i=0;i<changes.length-1;){
    const status=changes[i++];
    const previous=changes[i++];
    const path=/^[RC]/.test(status)?changes[i++]:previous;
    if(!isSource(path) || (status.startsWith("R") && !isSource(previous))){skipped.push(path);continue;}
    const before=status.startsWith("C")?[]:read(ancestor,previous), after=read(head,path);
    if(!before || !after){skipped.push(path);continue;}
    added.push(...subtract(after,before));removed.push(...subtract(before,after));
  }
  const regressions = added.flatMap(f => {
    if (f.purpose === "digest" && ["md5", "sha1", "sha-1"].includes(f.algorithm)) {
      return [{ ...f, rule: "legacy-digest", message: "Review the new digest use and confirm whether collision resistance is required." }];
    }
    if (/^aes(?:-\d+)?-ecb$/.test(f.algorithm ?? "")) {
      return [{ ...f, rule: "ecb-mode", message: "Review the new explicit ECB cipher mode and confirm the intended cryptographic design." }];
    }
    return [];
  });
  return {base:ancestor,head,added,removed:skipped.length?[]:removed,regressions,skipped,scope:"Changed JS/TS, Python, Go, Kotlin, Java and Swift blobs up to 1 MiB. Removals withheld when coverage is incomplete."};
}
