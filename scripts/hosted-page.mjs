import { copyFileSync, readFileSync, writeFileSync } from "node:fs";
import { dashboardTemplate } from "../src/dashboard-template.mjs";
writeFileSync(
  "dist/workspace.html",
  dashboardTemplate().split("</nav>")[0] +
    "</nav>" +
    readFileSync("hosted/workspace.html", "utf8") +
    "</body></html>",
);
copyFileSync("hosted/workspace.js", "dist/workspace.js");
copyFileSync("examples/buoy-monitor.yml", "dist/buoy-monitor.yml");
