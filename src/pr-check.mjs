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
