import { writeFileSync } from "node:fs";
import { browserBundle } from "../src/browser-build.mjs";
import { scan } from "../src/inventory.mjs";
import { assess } from "../src/exports.mjs";
import { html } from "../src/monitor.mjs";
import { basename, resolve } from "node:path";
const [source, output] = process.argv.slice(2);
if (!source || !output)
  throw Error(
    "Usage: node scripts/portable-dashboard.mjs source-directory output.html",
  );
const report = scan(source);
const context = {
  repository: basename(resolve(source)),
  observed: new Date().toISOString(),
  history: [],
  reviews: assess(report),
};
const page = html(report, context);
const script = browserBundle().replace(/<\/script/gi, "<\\/script");
writeFileSync(
  output,
  page.replace(
    '<script src="buoy-browser.js"></script>',
    () => "<script>" + script + "\n</script>",
  ),
  { mode: 0o600 },
);
