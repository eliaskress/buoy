#!/usr/bin/env node
import groups from "../web/groups.cjs";
import { dashboardTemplate } from "./dashboard-template.mjs";
import { randomUUID } from "node:crypto";
import { saveSession, clearSession } from "./session.mjs";
import { readFileSync, writeFileSync, renameSync } from "node:fs";
import { parseArgs } from "node:util";
import { assess, cbom, policies } from "./exports.mjs";
import { scan, diff } from "./inventory.mjs";

try {
  const {
    values,
    positionals: [command, ...args],
  } = parseArgs({
    allowPositionals: true,
    options: {
      output: { type: "string" },
      finding:{type:"string"},owner:{type:"string"},status:{type:"string"},reason:{type:"string"},reviews:{type:"string"},
      revision:{type:"string"}, "snapshot-date":{type:"string"}, pdf:{type:"boolean"},
      policy: { type: "string" },
      catalog: { type: "string" },
      feed: { type: "string" },
      "fail-on": { type: "string" },
      "upload-findings": { type: "boolean" },
      "explain-coverage": { type: "boolean" },
      "include-dependencies": { type: "boolean" },
      "dependency-depth": { type: "string" },
      once: { type: "boolean" },
      format: { type: "string", default: "text" },
      "fail-on-additions": { type: "boolean" },
      "fail-on-regressions": { type: "boolean" },
    },
  });
  if (command === "auth" && args.length === 1) {
    if (args[0] === "login") {
      const key =
        process.env.BUOY_WRITE_KEY ??
        (!process.stdin.isTTY ? readFileSync(0, "utf8").trim() : null);
      saveSession(
        key,
        new URL(process.env.BUOY_API_URL ?? "http://127.0.0.1:4173").origin,
      );
      console.log("Workspace key saved.");
    } else if (args[0] === "logout") {
      clearSession();
      console.log("Local session cleared.");
    } else throw Error("Choose auth login or auth logout.");
  } else if (command === "check-pr" && args.length === 2) {
    const { checkPr } = await import("./pr-check.mjs");
    const findings = checkPr(...args);
    for (const { file, line } of findings) {
      const safe = file.replace(/[%\r\n:,]/g, c => "%" + c.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0"));
      const message = "Hex key decoding lost its 64-character hexadecimal guard. Validate the key before Buffer.from(key, 'hex').";
      console.log(process.env.GITHUB_ACTIONS === "true" ? `::error file=${safe},line=${line}::${message}` : `${JSON.stringify(file)}:${line} ${message}`);
    }
    console.log(`Buoy PR check: ${findings.length} key-validation regression(s).`);
    if (findings.length) process.exitCode = 1;
  } else if(command==="migration-review" && args.length===1 && values.reviews){
    const {recordMigration}=await import("./migration-review.mjs");
    console.log(JSON.stringify(recordMigration(readFileSync(args[0],"utf8"),values.reviews,values),null,2));
  } else if(command==="assessment" && args.length===1 && values.output) {
    const {exportAssessment}=await import("./assessment.mjs");
    exportAssessment(readFileSync(args[0],"utf8"),values.output,{revision:values.revision,snapshotDate:values["snapshot-date"],pdf:values.pdf,reviews:values.reviews});
    console.log("Private assessment saved to "+values.output);
  } else if (command === "dependency-review" && args.length === 1) {
    const {dependencyReview}=await import("./dependency-review.mjs");
    const feed = values.feed ? JSON.parse(readFileSync(values.feed, "utf8")) : undefined;
    console.log(JSON.stringify(dependencyReview(JSON.parse(readFileSync(args[0],"utf8")), undefined, feed),null,2));
  } else if (command === "pr-inventory" && args.length === 2) {
    const {inventoryChanges}=await import("./pr-check.mjs");
    const result=inventoryChanges(...args);
    console.log(JSON.stringify(result,null,2));
    if ((values["fail-on-additions"] && result.added.length) ||
        (values["fail-on-regressions"] && result.regressions.length)) process.exitCode = 1;
  } else if (command === "readiness" && args.length === 1) {
    const { readiness } = await import("./readiness.mjs");
    console.log(JSON.stringify(readiness(JSON.parse(readFileSync(args[0],"utf8"))),null,2));
  } else if (command === "advisories" && args.length === 1) {
    const { matchAdvisories } = await import("./advisories.mjs");
    const entries = values.catalog
      ? JSON.parse(readFileSync(values.catalog,"utf8")).advisories.map(row=>row.entry).filter(entry=>entry.status==="published")
      : undefined;
    console.log(JSON.stringify(matchAdvisories(JSON.parse(readFileSync(args[0],"utf8")),entries),null,2));
  } else if (command === "rescore" && args.length === 1) {
    const report = JSON.parse(readFileSync(args[0], "utf8"));
    console.log(JSON.stringify(assess(report), null, 2));
  } else if (command === "version")
    console.log(
      JSON.parse(readFileSync(new URL("../package.json", import.meta.url)))
        .version,
    );
  else if (!command || command === "help")
    console.log(
      "buoy.\nKnow what keeps you afloat.\n\nbuoy scan [directory] [--explain-coverage] [--include-dependencies [--dependency-depth 1-8]] [--format text|json|sarif|html|cbom|policy]\nbuoy migration-review inventory.json --reviews directory --finding id --owner team --status planned|in-progress|exception|verified --reason text\nbuoy assessment inventory.json --output new-directory [--revision sha] [--snapshot-date YYYY-MM-DD] [--pdf]\nbuoy dependency-review <package-lock.json|bom.json> [--feed reviewed-osv.json]\nbuoy pr-inventory <base-sha> <head-sha> [--fail-on-additions|--fail-on-regressions]\nbuoy check-pr <base-sha> <head-sha>\nbuoy diff previous.json current.json [--fail-on-additions]\nbuoy monitor <repository> <private-output-directory> [--once]\nbuoy sync <directory> <repository> <revision>\nbuoy auth login|logout\nbuoy advisories inventory.json\nbuoy readiness inventory.json\nbuoy rescore inventory.json\nbuoy version",
    );
  else if (command === "sync" && args.length === 3) {
    const { sync } = await import("./sync.mjs");
    console.log(JSON.stringify(await sync(...args)));
  } else if (command === "monitor" && args.length === 2) {
    const { monitor } = await import("./monitor.mjs");
    await monitor(args[0], args[1], values.once);
  } else if (
    command === "scan" &&
    args.length <= 1 &&
    ["json", "sarif", "text", "html", "cbom", "policy"].includes(values.format)
  ) {
    if (values["dependency-depth"] !== undefined &&
        (!values["include-dependencies"] || !/^[1-8]$/.test(values["dependency-depth"]))) {
      throw Error("Use --dependency-depth 1–8 with --include-dependencies.");
    }
    const report = scan(args[0] ?? ".", {
      explainCoverage: values["explain-coverage"],
      dependencyDepth: values["include-dependencies"] ? Number(values["dependency-depth"] ?? 4) : 0,
    });
    const selected = values.policy
      ? policies.filter((p) => p.id === values.policy)
      : policies;
    if (!selected.length) throw Error("Unknown policy.");
    if (values["fail-on"] && values["fail-on"] !== "policy-violation")
      throw Error("Unknown failure condition.");
    const reviews = assess(report, selected);
    if (values.policy) report.policyResults = reviews;
    if (values["upload-findings"]) {
      if (!process.env.BUOY_REPOSITORY || !process.env.BUOY_REVISION)
        throw Error("Set BUOY_REPOSITORY and BUOY_REVISION for upload.");
      const { sync } = await import("./sync.mjs");
      await sync(
        args[0] ?? ".",
        process.env.BUOY_REPOSITORY,
        process.env.BUOY_REVISION,
        process.env,
        fetch,
        report,
      );
    }
    const lines = [];
    const output = (...parts) =>
      values.output ? lines.push(parts.join(" ")) : console.log(...parts);

    if (values.format === "cbom") {
      const { validateCbom } = await import("./validate-cbom.mjs");
      output(JSON.stringify(validateCbom(cbom(report)), null, 2));
    } else if (values.format === "policy")
      output(JSON.stringify(reviews, null, 2));
    else if (values.format === "html") {
      const page = dashboardTemplate();
      const data = JSON.stringify(report).replaceAll("<", "\\u003c");
      output(page.replace('id="initial">null', () => 'id="initial">' + data));
    } else if (values.format === "text") {
      output(report.coverage.analyzed + " files analyzed");
      if (report.coverage.dependencies) {
        output("First-party observations:", report.findings.filter(f => !f.dependency && f.purpose !== "dependency").length);
        output("Inherited observations:", report.findings.filter(f => f.dependency).length);
        output("Review candidates:", reviews.length);
      }
      for (const [group, count] of Object.entries(
        groups.inventoryCounts(report.findings),
      ))
        output(group, count);
      for (const f of report.findings)
        output(
          JSON.stringify(f.file) + ":" + f.line,
          f.method,
          f.algorithm ?? f.evidence,
          ...(f.dependency ? [f.dependency.chain.map(({ name, version }) => name + "@" + version).join(" > ")] : []),
        );
      output("Coverage", JSON.stringify(report.coverage));
    } else if (values.format === "json")
      output(JSON.stringify(report, null, 2));
    else {
      const results = report.findings.map((f) => ({
        ruleId: "cryptographic-inventory",
        level: "note",
        message: {
          text: f.method + " · " + (f.algorithm ?? f.evidence),
        },
        partialFingerprints: { buoyId: f.id },
        locations: [
          {
            physicalLocation: {
              artifactLocation: {
                uri: f.file.split("/").map(encodeURIComponent).join("/"),
              },
              region: { startLine: f.line },
            },
          },
        ],
      }));
      output(
        JSON.stringify(
          {
            version: "2.1.0",
            runs: [
              {
                tool: { driver: { name: "Buoy" } },
                results,
                properties: { coverage: report.coverage },
              },
            ],
          },
          null,
          2,
        ),
      );
    }
    if (values.output) {
      const temporary = values.output + "." + randomUUID() + ".tmp";
      writeFileSync(temporary, lines.join("\n") + "\n", {
        flag: "wx",
        mode: 0o600,
      });
      renameSync(temporary, values.output);
    }
    if (
      values["fail-on"] &&
      reviews.some((r) => r.policy.status === "policy violation")
    )
      process.exitCode = 1;
    if (report.coverage.skipped.length) process.exitCode = 2;
  } else if (command === "diff" && args.length === 2) {
    const changes = diff(
      ...args.map((path) => JSON.parse(readFileSync(path, "utf8"))),
    );
    console.log(JSON.stringify(changes, null, 2));
    if (values["fail-on-additions"] && changes.added.length)
      process.exitCode = 1;
  } else throw new Error("Unknown command or options. Run buoy help.");
} catch (error) {
  console.error("Buoy:", error.message);
  process.exitCode = 2;
}
