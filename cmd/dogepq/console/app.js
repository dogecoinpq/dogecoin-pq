"use strict";
(() => {
  const byId = id => document.getElementById(id);
  const text = (id, value) => { byId(id).textContent = value; };
  const node = (tag, value, style = "") => {
    const n = document.createElement(tag);
    n.textContent = value;
    n.className = style;
    return n;
  };
  const pair = (dl, label, value) => dl.append(node("dt", label), node("dd", value));
  const money = value => value.replace(/^\d+/, digits => digits.replace(/\B(?=(\d{3})+(?!\d))/g, ","));
  const token = location.hash.slice(1);
  history.replaceState(null, "", "/");
  let current, busy = "", pending = "", timer, last = "";
  const stages = {
    approved: "Checking the approved plan",
    proving: "Verifying new keys and backups",
    signing: "Checking legacy signatures",
    saved: "Saved all candidate IDs",
    submitting: "Submitting transactions",
    checking: "Checking outputs on the active node"
  };
  const labels = {
    confirmed: "Confirmed", mempool: "In mempool",
    "inputs-visible": "Inputs still visible", unresolved: "Unresolved"
  };

  function transfer(batch, index) {
    const item = node("article", "", "item");
    const head = node("div", "", "rowhead");
    head.append(node("span", "Transfer " + index), node("span", money(batch.Amount)));
    const dl = node("dl", "");
    pair(dl, "From", batch.Source);
    pair(dl, "To", batch.Destination);
    pair(dl, "HD path", "Account " + batch.Account + " / Receive " + batch.Index);
    pair(dl, "Fee", batch.Fee);
    const details = node("details", "");
    details.append(node("summary", "Inputs (" + batch.Inputs.length + ")"));
    for (const input of batch.Inputs)
      details.append(node("code", input.Outpoint + " · " + money(input.Amount)));
    item.append(head, dl, details);
    return item;
  }

  function observation(row, i) {
    const item = node("article", "", "item");
    const head = node("div", "", "rowhead");
    const confirmed = row.State === "confirmed";
    const label = labels[row.State] + (confirmed ? " · " + row.Confirmations + (row.Confirmations === 1 ? " block" : " blocks") : "");
    head.append(node("span", "Transfer " + (i + 1)), node("span", label, confirmed ? "pill good" : "pill"));
    item.append(head, node("code", row.TxID));
    return item;
  }

  function render(v) {
    current = v;
    const {Stage:stage, Done:done, Total:total} = v.Progress;
    const review = stage === "review", finalPage = v.Page === v.Pages;
    const running = Object.hasOwn(stages, stage);
    const end = ["observed", "uncertain", "stopped", "declined", "expired"].includes(stage);
    const mode = (review || ["cancelled","declined","expired"].includes(stage)) ? "review" : (v.Status || stage === "checking" ? "check" : "move");
    for (const step of ["review","move","check"])
      byId(step).classList.toggle("active", mode === step);
    byId("content").hidden = false;
    text("amount", money(v.Transfer));
    text("fee", v.Fee);
    text("count", v.Count);
    text("quote", v.Rate + "/kB · " + (v.Fallback ? "Policy floors only, no estimate" : "6-block estimate with policy floors") + " · Fee ceiling " + v.Limit);
    const notes = {
      review: v.Sources + " legacy addresses · " + v.Inputs + " confirmed inputs. Locked or pending funds may remain.",
      observed: "All outputs found. Mempool entries still need confirmation. Checking again every 5 seconds for up to 90 seconds.",
      uncertain: "Submission interrupted or unresolved. Check every candidate ID before taking further action. Nothing will be retried.",
      stopped: "No transactions were submitted. A preview may have used receive addresses.",
      declined: "You cancelled this review. No funds moved. A preview may have used receive addresses.",
      expired: "The review expired before approval. No funds moved. A preview may have used receive addresses.",
      cancelled: "Stopping before signing…"
    };
    if (stage === "observed" && v.Status) {
      const confirmed = v.Status.Rows.filter(row => row.State === "confirmed").length;
      notes.observed = confirmed + " confirmed · " + (v.Count - confirmed) + " in mempool. Checking again every 5 seconds for up to 90 seconds.";
    }
    text("title", review ? "Review your migration" : running ? "Migration in progress" :
      stage === "observed" ? "Output check complete" : stage === "uncertain" ? "Review required" : "Migration stopped");
    byId("note").className = stage === "uncertain" ? "warning" : "";
    text("note", notes[stage] || "Keep the wallet open. Closing this tab will not stop an approved migration.");
    byId("progress").hidden = !running;
    if (running) {
      text("stage", stages[stage] + (total ? " · " + done + " of " + total : ""));
      byId("bar").max = total || 1;
      if (total) byId("bar").value = done;
      else byId("bar").removeAttribute("value");
    }
    const pageKey = stage + "/" + v.Page + (v.Status ? JSON.stringify(v.Status) : "");
    if (last !== pageKey) {
      last = pageKey;
      byId("ack").checked = false;
      const rows = byId("rows");
      rows.replaceChildren();
      text("heading", v.Status ? "Output observations" : review ? "Transfers" : "Plan details");
      text("pages", v.Status ? v.Status.Rows.length + " transactions" : "Page " + v.Page + " of " + v.Pages);
      if (v.Status) rows.append(...v.Status.Rows.map(observation));
      else rows.append(...v.Batches.map((b,i) => transfer(b, (v.Page - 1) * v.PageSize + i + 1)));
      const pins = byId("pins");
      pins.replaceChildren();
      pair(pins, "Plan ID", v.PlanID);
      pair(pins, "Approval tip", v.Tip);
      if (v.Status) pair(pins, "Observed tip", v.Status.Tip || "Unavailable");
    }
    byId("cancel").hidden = !review;
    byId("back").hidden = !review || v.Page === 1;
    byId("next").hidden = !review || finalPage;
    byId("consent").hidden = byId("approve").hidden = !review || !finalPage;
    byId("approve").disabled = !byId("ack").checked;
    byId("close").hidden = !end;
    if (!end || v.Status) timer = setTimeout(() => request("status"), review ? 1200 : v.Status ? 2000 : 350);
  }

  function offline(message) {
    byId("content").hidden = true;
    text("title", "Session closed");
    text("note", message);
  }
  async function request(action) {
    if (busy) {
      if (busy === "status" && action !== "status" && !pending) pending = action;
      return;
    }
    busy = action;
    clearTimeout(timer);
    try {
      if (!token) throw Error();
      const r = await fetch("/action", {
        signal: AbortSignal.timeout(8000),
        method: "POST", body: action, credentials: "omit", redirect: "error",
        headers: {Authorization: "Bearer " + token}
      });
      if (r.status === 409 && action !== "status") {
        pending = "status";
        return;
      }
      if (!r.ok) throw Error();
      if (action === "close") return offline("Keep your backups and the private wallet record.");
      render(await r.json());
      if (/^(back|next|approve) /.test(action)) window.scrollTo(0, 0);
    } catch {
      pending = "";
      if (current?.Status || ["stopped","declined","expired"].includes(current?.Progress.Stage)) {
        if (current.Status) {
          const warning = current.Progress.Stage === "uncertain" ? "Do not retry. Check every candidate ID. " : "";
          text("note", warning + "Live updates ended. This is the last snapshot. Check the wallet host for the latest status.");
        }
        byId("close").hidden = true;
      } else {
        offline("Check the private wallet host for the saved plan. Never assume a lost connection cancelled a transaction.");
      }
    } finally {
      busy = "";
      const next = pending;
      pending = "";
      if (next && (next === "status" || next === "close" || current?.Progress.Stage === "review")) request(next);
    }
  }
  byId("ack").onchange = () => { byId("approve").disabled = !byId("ack").checked; };
  byId("approve").onclick = () => { if (byId("ack").checked) request("approve " + current.PlanID); };
  for (const action of ["next","back"]) byId(action).onclick = () => request(action + " " + current.Page);
  for (const action of ["cancel","close"]) byId(action).onclick = () => request(action);
  request("status");
})();
