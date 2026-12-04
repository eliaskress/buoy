import test from "node:test";
import assert from "node:assert/strict";
import { monthlyQuote } from "../src/cloud-pricing.mjs";

test("Cloud quotes apply the workspace minimum and approved repository rate", () => {
  for (const [repos, dollars] of [[0,29],[1,29],[5,29],[10,29],[11,32],[15,44],[25,74],[50,149],[100,299]])
    assert.equal(monthlyQuote(repos).totalCents, dollars * 100);
  assert.deepEqual(monthlyQuote(11), { additional: 1, additionalCents: 300, totalCents: 3200 });
  for (const invalid of [-1, 1.1, "11", NaN, Infinity, Number.MAX_SAFE_INTEGER])
    assert.throws(() => monthlyQuote(invalid), RangeError);
});
