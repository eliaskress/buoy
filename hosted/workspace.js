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
let needsApproval = false;
let pendingApproval;
const submitButton = el("enroll").querySelector("button");
function clearApproval() {
  pendingApproval = undefined;
  submitButton.textContent = "Generate repository key";
}
el("enroll").addEventListener("input", () => { clearApproval(); message(""); });
async function refresh() {
  const [billing, rows] = await Promise.all([
    api("billing/status"),
    api("monitor"),
  ]);
  el("signal").hidden = !(billing.active && billing.signalAvailable);
  el("signal-events").replaceChildren();
  el("signal-more").hidden=true;
  if(!el("signal").hidden) await loadEvents();
  needsApproval = billing.expansionAvailable && billing.plan === "paid" && rows.length >= 10;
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
async function loadEvents(before) {
  const rows=await api("monitor","POST",{operation:"signal-inbox",before});
  const container=el("signal-events");
  if(!rows.length && !before) container.textContent="No advisory events yet. Enable advisory emails on an enrolled repository to start.";
  for(const row of rows){
    const article=document.createElement("article");
    const text=(tag,value)=>{const e=document.createElement(tag);e.textContent=value;article.append(e);};
    const d=row.details;
    text("h3",d.advisory.title);text("p",row.repo+" · "+d.commit+" · "+d.kind);
    text("p",d.advisory.confidence+" "+d.advisory.action);
    for(const f of [...d.locations,...d.priorLocations]) text("code",f.file+":"+f.line+" · "+f.method+" ");
    if(row.review) text("p",row.review.status+" · "+row.review.reason);
    else {
      const form=document.createElement("form"),select=document.createElement("select"),reason=document.createElement("input"),button=document.createElement("button");
      select.setAttribute("aria-label","Decision");
      for(const s of ["investigating","accepted","dismissed"])select.add(new Option(s,s));
      reason.required=true;reason.maxLength=1200;reason.setAttribute("aria-label","Reason");reason.placeholder="Reason for decision";button.textContent="Record decision";
      form.append(select,reason,button);article.append(form);
      form.onsubmit=run(async()=>{await api("monitor","POST",{operation:"signal-review",id:row.id,status:select.value,reason:reason.value});await refresh();});
    }
    container.append(article);
  }
  el("signal-more").hidden=rows.length<50;
  if(rows.length)el("signal-more").onclick=run(()=>loadEvents(rows.at(-1).id));
}
el("admin").oninput = () => {
  pendingApproval = undefined;
  el("workspace").hidden = true;
  el("signal").hidden=true;el("signal-events").replaceChildren();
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
  const enrollment = { repository: el("repo").value.trim(), recipient: el("email").value.trim() };
  let result;
  if (needsApproval) {
    const fingerprint = JSON.stringify(enrollment);
    if (pendingApproval?.fingerprint !== fingerprint) {
      const quote = await api("monitor/quote", "POST", enrollment);
      const usd = cents => (cents / 100).toLocaleString("en-US", {style:"currency", currency:"USD"});
      message("Add " + enrollment.repository + " for $3/month? Monthly bill changes from " +
        usd(quote.current) + " to " + usd(quote.revised) + ". Due now: " + usd(quote.due) + ".");
      pendingApproval = {fingerprint, id: quote.id};
      submitButton.textContent = "Approve charge and enroll repository";
      return;
    }
    result = await api("monitor/approve", "POST", {id: pendingApproval.id});
    clearApproval();
  } else result = await api("monitor", "POST", enrollment);
  const {key} = result;
  el("token").textContent = key;
  el("origin").textContent = location.origin;
  el("setup").hidden = false;
  await refresh();
});
