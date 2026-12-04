import { copyFileSync, readFileSync, writeFileSync } from "node:fs";
import { dashboardTemplate } from "../src/dashboard-template.mjs";
const page = readFileSync("dist/index.html", "utf8");
writeFileSync(
  "dist/index.html",
  page.replace(
    "<h2>Scan a repository</h2>",
    '<p><a href="workspace.html">Open monitoring workspace</a></p><h2>Scan a repository</h2>',
  ),
);
writeFileSync(
  "dist/workspace.html",
  dashboardTemplate().split("</nav>")[0] +
    "</nav>" +
    readFileSync("hosted/workspace.html", "utf8") +
    "</body></html>",
);
copyFileSync("hosted/workspace.js", "dist/workspace.js");
copyFileSync("examples/buoy-monitor.yml", "dist/buoy-monitor.yml");
