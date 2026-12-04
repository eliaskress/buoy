#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { assess, cbom } from "./exports.mjs";
import { scan, diff } from "./inventory.mjs";

try {
  const {
    values,
    positionals: [command, ...args],
  } = parseArgs({
    allowPositionals: true,
    options: {
      once: { type: "boolean" },
      format: { type: "string", default: "text" },
      "fail-on-additions": { type: "boolean" },
    },
  });
  if (command === "version")
    console.log(
      JSON.parse(readFileSync(new URL("../package.json", import.meta.url)))
        .version,
    );
  else if (!command || command === "help")
    console.log(
      "buoy.\nKnow what keeps you afloat.\n\nbuoy scan [directory] [--format text|json|sarif|html|cbom|policy]\nbuoy diff previous.json current.json [--fail-on-additions]\nbuoy monitor <repository> <private-output-directory> [--once]\nbuoy sync <directory> <repository> <revision>\nbuoy version",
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
    const report = scan(args[0] ?? ".");
    if (values.format === "cbom") {
      const { validateCbom } = await import("./validate-cbom.mjs");
      console.log(JSON.stringify(validateCbom(cbom(report)), null, 2));
    } else if (values.format === "policy")
      console.log(JSON.stringify(assess(report), null, 2));
    else if (values.format === "html") {
      const page = readFileSync(
        new URL("../web/index.html", import.meta.url),
        "utf8",
      );
      const data = JSON.stringify(report).replaceAll("<", "\\u003c");
      console.log(
        page.replace('id="initial">null', () => 'id="initial">' + data),
      );
    } else if (values.format === "text") {
      console.log(
        report.coverage.analyzed +
          " source files analyzed · " +
          report.findings.length +
          " observations",
      );
      for (const f of report.findings)
        console.log(
          JSON.stringify(f.file) + ":" + f.line,
          f.method,
          f.algorithm ?? "(unresolved)",
        );
      console.log("Coverage", JSON.stringify(report.coverage));
    } else if (values.format === "json")
      console.log(JSON.stringify(report, null, 2));
    else {
      const results = report.findings.map((f) => ({
        ruleId: "node-crypto-usage",
        level: "note",
        message: {
          text: f.method + " · " + (f.algorithm ?? "unresolved algorithm"),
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
      console.log(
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
