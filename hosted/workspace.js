const el = (id) => document.getElementById(id);
const message = (text) => {
  el("status").textContent = text;
};
async function api(path, method = "GET", data) {
  const response = await fetch("/v1/" + path, {
    method,
    redirect: "error",
    cache: "no-store",
    headers: {
      Authorization: "Bearer " + el("admin").value,
      "Content-Type": "application/json",
    },
    body: data ? JSON.stringify(data) : undefined,
  });
  if (!response.ok) {
    const failure = await response.json().catch(() => ({}));
    throw Error(failure.error || "Request failed (" + response.status + ").");
  }
  return response.json();
}
function run(fn) {
  return async (event) => {
    event.preventDefault();
    try {
      message("");
      await fn();
    } catch (e) {
      message(e.message);
    }
  };
}
async function refresh() {
  const [billing, rows] = await Promise.all([
    api("billing/status"),
    api("monitor"),
  ]);
  const messages = {
    paid: "Monitoring subscription active.",
    eligible: "Start a 14-day trial for up to ten repositories. Your trial ends automatically.",
    expired: "Your trial has ended. Hosted monitoring is suspended.",
    inactive: "Contact Blue Jetty for monitoring access.",
  };
  el("subscription").textContent = billing.plan === "trial"
    ? "Monitoring trial active through " + new Date(billing.expiresAt).toLocaleDateString() + "."
    : messages[billing.plan] || messages.inactive;
  el("trial").hidden = billing.plan !== "eligible";
  el("checkout").hidden = !billing.checkoutAvailable || billing.plan === "paid";
  el("portal").hidden = !billing.checkoutAvailable || billing.plan !== "paid";
  el("workspace").hidden = false;
  el("list").replaceChildren();
  for (const row of rows) {
    const item = document.createElement("li"),
      button = document.createElement("button");
    item.textContent =
      row.repo +
      " · " +
      row.state +
      " · Last complete scan " +
      (row.successful || "pending") +
      " · Due " +
      row.due +
      " ";
    button.textContent = "Disconnect and delete history";
    button.onclick = run(async () => {
      if (
        !confirm(
          "Permanently delete monitoring history for " +
            row.repo +
            " and revoke its key?",
        )
      )
        return;
      await api("monitor", "DELETE", { id: row.id });
      await refresh();
    });
    const rotate = document.createElement("button");
    rotate.textContent = "Rotate repository key";
    rotate.onclick = run(async () => {
      if (!confirm("Replace the current repository key for " + row.repo + "?"))
        return;
      const { key } = await api("monitor/rotate", "POST", { id: row.id });
      el("token").textContent = key;
      el("origin").textContent = location.origin;
      el("setup").hidden = false;
    });
    const advisory = document.createElement("button");
    advisory.textContent = row.advisory_alerts ? "Turn off advisory emails" : "Email me when guidance matches this inventory";
    advisory.onclick = run(async () => {
      await api("monitor", "POST", { operation: "advisory-preference", id: row.id, advisoryAlerts: !row.advisory_alerts });
      await refresh();
    });
    item.append(advisory, rotate, button);
    el("list").append(item);
  }
}
el("admin").oninput = () => {
  el("workspace").hidden = true;
  el("setup").hidden = true;
  el("token").textContent = "";
};
el("refresh").onclick = run(refresh);
el("trial").onclick = run(async () => {
  await api("billing/trial", "POST");
  await refresh();
});
for (const id of ["checkout", "portal"])
  el(id).onclick = run(async () => {
    const { url } = await api("billing/" + id, "POST");
    if (
      !["https://checkout.stripe.com", "https://billing.stripe.com"].includes(
        new URL(url).origin,
      )
    )
      throw Error("Unexpected billing destination.");
    location.assign(url);
  });
el("enroll").onsubmit = run(async () => {
  const { key } = await api("monitor", "POST", {
    repository: el("repo").value.trim(),
    recipient: el("email").value.trim(),
  });
  el("token").textContent = key;
  el("origin").textContent = location.origin;
  el("setup").hidden = false;
  await refresh();
});
