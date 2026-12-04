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
  if (!response.ok) throw Error("Request failed (" + response.status + ").");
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
  el("subscription").textContent = billing.active
    ? "Monitoring subscription active."
    : "Activate a subscription to connect a repository.";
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
    item.append(rotate, button);
    el("list").append(item);
  }
}
el("admin").oninput = () => {
  el("workspace").hidden = true;
  el("setup").hidden = true;
  el("token").textContent = "";
};
el("refresh").onclick = run(refresh);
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
