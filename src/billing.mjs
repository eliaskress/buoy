import { createHmac, timingSafeEqual } from "node:crypto";
import { RequestError } from "./store.mjs";

// Buoy subscriptions are independent of Blue Jetty app licenses.
export function billing(config, transport = fetch) {
  const live = config.mode === "live";
  if (
    (live && !config.returnUrl?.startsWith("https://")) ||
    !(live ? /^(?:rk|sk)_live_/.test(config.key) : /^(?:rk|sk)_test_/.test(config.key)) ||
    !config.secret?.startsWith("whsec_") ||
    !config.price?.startsWith("price_")
  )
    return null;
  async function stripe(path, params, idempotency) {
    const response = await transport("https://api.stripe.com/v1/" + path, {
      method: params ? "POST" : "GET",
      redirect: "error",
      signal: AbortSignal.timeout(8000),
      headers: {
        Authorization: "Bearer " + config.key,
        ...(idempotency ? { "Idempotency-Key": idempotency } : {}),
      },
      body: params ? new URLSearchParams(params) : undefined,
    });
    if (!response.ok)
      throw new RequestError(502, "Stripe request failed.");
    return response.json();
  }
  async function customer(db, workspace) {
    const existing = (
      await db.query("SELECT customer FROM customers WHERE workspace=$1", [
        workspace,
      ])
    ).rows[0];
    if (existing) return existing.customer;
    const value = await stripe(
      "customers",
      { "metadata[workspace]": workspace },
      "buoy-customer-" + workspace,
    );
    await db.query(
      "INSERT INTO customers VALUES($1,$2) ON CONFLICT(workspace) DO NOTHING",
      [workspace, value.id],
    );
    return (
      await db.query("SELECT customer FROM customers WHERE workspace=$1", [
        workspace,
      ])
    ).rows[0].customer;
  }
  async function status(db, workspace) {
    const known = (
      await db.query("SELECT customer FROM customers WHERE workspace=$1", [
        workspace,
      ])
    ).rows[0];
    if (!known) return { active: false };
    const subs = await stripe(
      "subscriptions?customer=" +
        encodeURIComponent(known.customer) +
        "&price=" +
        encodeURIComponent(config.price) +
        "&status=all&limit=100",
    );
    return {
      previouslySubscribed: subs.data.length > 0,
      active: subs.data.some((s) => ["active", "trialing"].includes(s.status)),
    };
  }
  return {
    status,
    async quoteRepository(db, workspace, extraPrice, quantity, timestamp) {
      const customer = (await db.query("SELECT customer FROM customers WHERE workspace=$1", [workspace])).rows[0]?.customer;
      if (!customer) throw new RequestError(409, "A paid workspace is required.");
      const query = new URLSearchParams({ customer, price: config.price, status: "active", limit: "2" });
      const { data } = await stripe("subscriptions?" + query);
      const sub = data[0];
      if (data.length !== 1 || sub.cancel_at_period_end || sub.pending_update || sub.items.has_more)
        throw new RequestError(409, "Review the subscription before adding a repository.");
      const base = sub.items.data.find(item => item.price.id === config.price);
      const extra = sub.items.data.find(item => item.price.id === extraPrice);
      if (sub.items.data.length !== (extra ? 2 : 1) || base?.quantity !== 1 ||
          base.price.unit_amount !== 2900 || base.price.currency !== "usd" ||
          base.price.recurring?.interval !== "month" || (extra?.quantity ?? 0) !== quantity - 1)
        throw new RequestError(409, "Subscription quantities or prices need reconciliation.");
      const price = extra?.price ?? await stripe("prices/" + encodeURIComponent(extraPrice));
      if (price.unit_amount !== 300 || price.currency !== "usd" || price.recurring?.interval !== "month" ||
          price.recurring.interval_count !== 1 || price.recurring.usage_type !== "licensed")
        throw new RequestError(409, "Additional repository pricing needs review.");
      const item = extra ? { id: extra.id } : { price: extraPrice };
      const change = { ...item, quantity: String(quantity) };
      const params = { subscription: sub.id, customer, "subscription_details[proration_date]": String(timestamp),
        "subscription_details[proration_behavior]": "always_invoice" };
      for (const [k,v] of Object.entries(change)) params["subscription_details[items][0][" + k + "]"] = v;
      const invoice = await stripe("invoices/create_preview", params);
      if (invoice.currency !== "usd" || !Number.isSafeInteger(invoice.amount_due) || invoice.amount_due < 0)
        throw new RequestError(502, "Unexpected invoice preview.");
      return { subscription: sub.id, change, due: invoice.amount_due, timestamp, quantity };
    },
    async approveRepository(quote, id) {
      const params = { proration_date: String(quote.timestamp), proration_behavior: "always_invoice",
        payment_behavior: "error_if_incomplete", "expand[]": "latest_invoice" };
      for (const [k,v] of Object.entries(quote.change)) params["items[0][" + k + "]"] = v;
      const sub = await stripe("subscriptions/" + encodeURIComponent(quote.subscription), params, "buoy-repository-" + id);
      const invoice = sub.latest_invoice;
      if (sub.id !== quote.subscription || invoice?.status !== "paid" || invoice.currency !== "usd" ||
          invoice.amount_due !== quote.due || !invoice.id)
        throw new RequestError(409, "Invoice requires reconciliation before enrollment.");
      return invoice.id;
    },
    async reduceRepositoryQuantity(db, workspace, extraPrice, remaining, monitorId) {
      const customer = (await db.query("SELECT customer FROM customers WHERE workspace=$1", [workspace])).rows[0]?.customer;
      if (!customer) throw new RequestError(409, "Repository billing needs reconciliation.");
      const query = new URLSearchParams({ customer, price: config.price, status: "all", limit: "100" });
      const page = await stripe("subscriptions?" + query);
      const continuing = page.data.filter(sub => !["canceled", "incomplete_expired"].includes(sub.status));
      if (page.has_more || continuing.length > 1)
        throw new RequestError(409, "Review subscriptions before disconnecting.");
      if (!continuing.length) return;
      const [sub] = continuing;
      if (sub.items.has_more || sub.pending_update)
        throw new RequestError(409, "Subscription update requires reconciliation.");
      const item = sub.items.data.find(entry => entry.price.id === extraPrice);
      // A retry can observe the Stripe change before the database transaction commits.
      if ((item?.quantity ?? 0) === remaining) return;
      if (item?.quantity !== remaining + 1)
        throw new RequestError(409, "Additional repository quantity needs reconciliation.");
      const change = { "items[0][id]": item.id, proration_behavior: "none" };
      if (remaining) change["items[0][quantity]"] = String(remaining);
      else change["items[0][deleted]"] = "true";
      const updated = await stripe("subscriptions/" + encodeURIComponent(sub.id), change, "buoy-disconnect-" + monitorId);
      const result = updated.items?.data?.find(entry => entry.price.id === extraPrice);
      if (updated.id !== sub.id || !updated.items || updated.items.has_more || (result?.quantity ?? 0) !== remaining)
        throw new RequestError(409, "Verify the subscription change before disconnecting.");
    },
    async session(db, workspace, portal) {
      const id = await customer(db, workspace);
      if (portal)
        return (
          await stripe("billing_portal/sessions", {
            customer: id,
            return_url: config.returnUrl,
          })
        ).url;
      const params = {
        mode: "subscription",
        client_reference_id: workspace,
        customer: id,
        "line_items[0][price]": config.price,
        "line_items[0][quantity]": "1",
        success_url: config.returnUrl,
        cancel_url: config.returnUrl,
      };
      return (
        await stripe(
          "checkout/sessions",
          params,
          "buoy-checkout-v2-" + workspace + "-" + Math.floor(Date.now() / 1800000),
        )
      ).url;
    },
    async webhook(db, body, header) {
      const entries = (header ?? "").split(",").map((s) => s.split("="));
      const time = entries.find(([k]) => k === "t")?.[1];
      const expected = createHmac("sha256", config.secret)
        .update(time + "." + body)
        .digest();
      const valid =
        time &&
        /^\d+$/.test(time) &&
        Math.abs(Date.now() / 1000 - Number(time)) <= 300 &&
        entries.some(
          ([k, v]) =>
            k === "v1" &&
            /^[a-f0-9]{64}$/.test(v) &&
            timingSafeEqual(Buffer.from(v, "hex"), expected),
        );
      if (!valid) throw new RequestError(400, "Invalid webhook signature.");
      let event;
      try {
        event = JSON.parse(body);
      } catch {
        throw new RequestError(400, "Invalid webhook payload.");
      }
      if (event.livemode !== live || typeof event.id !== "string")
        throw new RequestError(400, "Stripe event mode mismatch.");
      // Only retain event metadata. Subscription access is evaluated from current Stripe state.
      await db.query(
        "INSERT INTO billing_events VALUES($1,$2,now()) ON CONFLICT DO NOTHING",
        [event.id, event.type],
      );
      return { received: true };
    },
  };
}
