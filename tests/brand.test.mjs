import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dashboardTemplate } from "../src/dashboard-template.mjs";

test("directly served dashboard includes the same brand and filters as exported dashboards", () => {
  const page = readFileSync(new URL("../web/index.html", import.meta.url), "utf8");
  assert.equal(page, dashboardTemplate());
  assert.match(page, /src="data:image\/png;base64,/);
  assert.match(page, /function inventoryCounts\(/);
});
