import { randomUUID } from "node:crypto";
import { RequestError } from "../src/store.mjs";
import { cloudPlan, monthlyQuote } from "../src/cloud-pricing.mjs";
import { validateEnrollment, insertEnrollment } from "./monitor.mjs";

export async function lockWorkspace(tx, workspace) {
  await tx.query("SELECT id FROM workspaces WHERE id=$1 FOR UPDATE", [workspace]);
}
export async function checkPending(tx, workspace) {
  const pending = await tx.query("SELECT id FROM repository_approvals WHERE workspace=$1 AND state='pending'", [workspace]);
  if (pending.rows.length) throw new RequestError(409, "Complete the pending repository approval first.");
}
async function quantity(tx, workspace, repo) {
  const row = (await tx.query(
    "SELECT count(*)::int AS n, count(*) FILTER (WHERE lower(repo)=lower($2))::int AS duplicates FROM monitors WHERE workspace=$1",
    [workspace, repo])).rows[0];
  if (row.duplicates) throw new RequestError(409, "Repository already connected.");
  if (row.n < cloudPlan.includedRepositories) throw new RequestError(409, "This repository fits the included allowance.");
  return monthlyQuote(row.n + 1).additional;
}
export async function preview(db, workspace, input, payments, price) {
  validateEnrollment(input.repository, input.recipient);
  return db.transaction(async tx => {
    await lockWorkspace(tx, workspace);
    await checkPending(tx, workspace);
    const extra = await quantity(tx, workspace, input.repository);
    const quote = await payments.quoteRepository(tx, workspace, price, extra, Math.floor(Date.now()/1000));
    const id = randomUUID();
    await tx.query("INSERT INTO repository_approvals(id,workspace,repo,recipient,quote) VALUES($1,$2,$3,$4,$5::text::jsonb)",
      [id, workspace, input.repository, input.recipient, JSON.stringify(quote)]);
    const count = cloudPlan.includedRepositories + extra;
    return { id, current: monthlyQuote(count-1).totalCents, revised: monthlyQuote(count).totalCents, due: quote.due };
  });
}
export async function approve(db, workspace, id, payments, price) {
  if (typeof id !== "string" || !/^[a-f0-9-]{36}$/.test(id)) throw new RequestError(422, "Invalid approval.");
  const approval = await db.transaction(async tx => {
    await lockWorkspace(tx, workspace);
    const row = (await tx.query("SELECT *, CASE WHEN jsonb_typeof(quote)='string' THEN (quote #>> '{}')::jsonb ELSE quote END AS approved_quote FROM repository_approvals WHERE id=$1 AND workspace=$2", [id, workspace])).rows[0];
    if (!row || row.state === "complete") throw new RequestError(409, "Refresh the workspace to see the current repository status.");
    row.quote = row.approved_quote;
    const age = Date.now()/1000 - row.quote.timestamp;
    if (row.state === "pending") {
      if (age > 82800) throw new RequestError(409, "Contact support to reconcile the pending invoice.");
      return row;
    }
    await checkPending(tx, workspace);
    if (age > 300) throw new RequestError(409, "Request a fresh invoice preview.");
    const extra = await quantity(tx, workspace, row.repo);
    const fresh = await payments.quoteRepository(tx, workspace, price, extra, row.quote.timestamp);
    if (fresh.quantity !== row.quote.quantity || fresh.due !== row.quote.due || fresh.subscription !== row.quote.subscription ||
        fresh.change.id !== row.quote.change.id || fresh.change.price !== row.quote.change.price)
      throw new RequestError(409, "Subscription changed. Request a fresh invoice preview.");
    await tx.query("UPDATE repository_approvals SET state='pending' WHERE id=$1", [id]);
    return row;
  });
  const invoice = await payments.approveRepository(approval.quote, id);
  return db.transaction(async tx => {
    await lockWorkspace(tx, workspace);
    const claimed = await tx.query("UPDATE repository_approvals SET state='complete', invoice=$2 WHERE id=$1 AND state='pending' RETURNING id", [id, invoice]);
    if (!claimed.rows.length) throw new RequestError(409, "Repository approval already completed.");
    const result = await insertEnrollment(tx, workspace, approval.repo, approval.recipient, cloudPlan.includedRepositories + approval.quote.quantity);
    return { ...result, invoice };
  });
}
