import { createHmac, timingSafeEqual } from "node:crypto";
import { RequestError } from "./store.mjs";

// Sandbox-only configuration is independent of Blue Jetty app licenses.
export function billing(config, transport = fetch) {
  const live = config.mode === "live";
  if (
    (live && !config.returnUrl?.startsWith("https://")) ||
    !config.key?.startsWith(live ? "sk_live_" : "sk_test_") ||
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
      active: subs.data.some((s) => ["active", "trialing"].includes(s.status)),
    };
  }
  return {
    status,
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
          "buoy-checkout-" + workspace + "-" + Math.floor(Date.now() / 1800000),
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
