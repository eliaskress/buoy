const form = document.querySelector("#open"),
  output = document.querySelector("#events");
const element = (tag, text) =>
  Object.assign(document.createElement(tag), { textContent: text });
async function inbox() {
  const headers = {
    Authorization: "Bearer " + document.querySelector("#key").value.trim(),
  };
  const response = await fetch("/v1/signal/events", { headers });
  if (!response.ok)
    throw Error("Could not open inbox. Check the workspace key.");
  const rows = await response.json();
  output.replaceChildren(element("p", rows.length + " advisory events"));
  const groups = Map.groupBy(
    rows,
    (row) => row.details.advisory.id + "@" + row.details.advisory.revision,
  );
  for (const group of groups.values()) {
    output.append(
      element(
        "h3",
        group[0].details.advisory.title +
          " · " +
          new Set(group.map((row) => row.repository)).size +
          " repositories",
      ),
    );
    for (const row of group) {
      const d = row.details,
        card = document.createElement("article");
      card.append(
        element("small", row.repository + " · " + d.commit + " · " + d.kind),
        element("h3", d.advisory.title),
        element("p", d.advisory.confidence),
        element("p", d.advisory.action),
      );
      for (const loc of [...d.locations, ...d.priorLocations])
        card.append(
          element(
            "div",
            loc.file +
              ":" +
              loc.line +
              " · " +
              loc.method +
              " · " +
              loc.algorithm,
          ),
        );
      card.append(
        element(
          "small",
          "Inventory coverage: " +
            d.coverage.analyzed +
            " analyzed, " +
            d.coverage.unsupported +
            " unsupported, " +
            d.coverage.excluded +
            " excluded.",
        ),
      );
      if (row.acknowledged_at) card.append(element("p", "Acknowledged"));
      else {
        const button = element("button", "Acknowledge");
        button.onclick = async () => {
          try {
            const result = await fetch(
              "/v1/signal/events/" + row.id + "/acknowledge",
              { method: "POST", headers },
            );
            if (!result.ok)
              throw Error("Use an admin key to acknowledge this event.");
            await inbox();
          } catch (e) {
            card.append(element("p", e.message));
          }
        };
        card.append(document.createElement("br"), button);
      }
      if (row.review)
        card.append(
          element("p", row.review.status + " · " + row.review.reason),
        );
      else {
        const select = element("select", "");
        select.setAttribute("aria-label", "Review decision");
        for (const status of ["investigating", "accepted", "dismissed"])
          select.append(element("option", status));
        const reason = element("input", "");
        reason.placeholder = "Reason for decision";
        reason.maxLength = 1200;
        reason.setAttribute("aria-label", "Reason for decision");
        const save = element("button", "Record decision");
        save.onclick = async () => {
          try {
            const r = await fetch("/v1/signal/events/" + row.id + "/review", {
              method: "POST",
              headers: { ...headers, "content-type": "application/json" },
              body: JSON.stringify({
                status: select.value,
                reason: reason.value,
              }),
            });
            if (!r.ok) throw Error((await r.json()).error);
            await inbox();
          } catch (e) {
            card.append(element("p", e.message));
          }
        };
        card.append(document.createElement("p"), select, reason, save);
      }
      output.append(card);
    }
  }
}
form.onsubmit = (e) => {
  e.preventDefault();
  inbox().catch((e) => output.replaceChildren(element("p", e.message)));
};
