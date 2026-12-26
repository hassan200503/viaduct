package admin

const consoleHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Viaduct Admin</title>
<link rel="stylesheet" href="/admin/assets/app.css">
</head>
<body>
<main>
<h1>Viaduct Admin</h1>
<p id="status">Loading...</p>
<p id="who"></p>
<div id="signin" hidden>
  <a class="button" href="/admin/login">Sign in with your identity provider</a>
  <h2>Local break-glass</h2>
  <p class="muted">Use a one-time token from <code>viaduct admin break-glass</code>. Each token works once and expires quickly.</p>
  <label for="break-glass-token">Break-glass token</label>
  <input id="break-glass-token" type="password" autocomplete="off" spellcheck="false">
  <div class="row">
    <button id="break-glass-submit" type="button" class="secondary">Use break-glass token</button>
  </div>
  <p id="break-glass-result" role="status"></p>
</div>
<div id="editor" hidden>
  <h2>Egress policy</h2>
  <p class="muted">Deny by default. Explicit deny wins. Save writes the policy file atomically.</p>
  <textarea id="policy" spellcheck="false" aria-label="Policy JSON"></textarea>
  <div class="row">
    <button id="save" type="button">Save policy</button>
    <button id="logout" type="button" class="secondary">Sign out</button>
  </div>
  <p id="message" role="status"></p>
  <h2>Test a connection</h2>
  <p class="muted">Simulates one open against the saved policy. No connection is made and no decision is logged.</p>
  <label for="sim-subjects">Subjects (comma separated)</label>
  <input id="sim-subjects" type="text" autocomplete="off" placeholder="user:alice@example.com, group:eng">
  <div class="grid">
    <label for="sim-host">Host<input id="sim-host" type="text" autocomplete="off" placeholder="example.com"></label>
    <label for="sim-ip">IP (optional)<input id="sim-ip" type="text" autocomplete="off" placeholder="203.0.113.10"></label>
    <label for="sim-port">Port<input id="sim-port" type="text" inputmode="numeric" autocomplete="off" placeholder="443"></label>
    <label for="sim-protocol">Protocol
      <select id="sim-protocol"><option value="tcp">tcp</option><option value="udp">udp</option></select>
    </label>
  </div>
  <div class="row">
    <button id="sim-run" type="button">Check</button>
  </div>
  <p id="sim-result" role="status"></p>
  <h2>Audit log</h2>
  <p class="muted">Read recent events or verify the retained hash chains. Audit reads are recorded.</p>
  <div class="row">
    <label for="audit-limit">Events<input id="audit-limit" type="number" min="1" max="200" value="50"></label>
    <button id="audit-load" type="button">Load events</button>
    <button id="audit-verify" type="button" class="secondary">Verify chain</button>
  </div>
  <p id="audit-result" role="status"></p>
  <ul id="audit-list" class="audit-list"></ul>
</div>
</main>
<script src="/admin/assets/app.js" defer></script>
</body>
</html>
`

const consoleJS = `(function () {
  "use strict";
  var csrf = "";
  var statusEl = document.getElementById("status");
  var whoEl = document.getElementById("who");
  var signinEl = document.getElementById("signin");
  var breakGlassTokenEl = document.getElementById("break-glass-token");
  var breakGlassSubmitEl = document.getElementById("break-glass-submit");
  var breakGlassResultEl = document.getElementById("break-glass-result");
  var editorEl = document.getElementById("editor");
  var policyEl = document.getElementById("policy");
  var saveEl = document.getElementById("save");
  var logoutEl = document.getElementById("logout");
  var messageEl = document.getElementById("message");
  var simSubjectsEl = document.getElementById("sim-subjects");
  var simHostEl = document.getElementById("sim-host");
  var simIPEl = document.getElementById("sim-ip");
  var simPortEl = document.getElementById("sim-port");
  var simProtocolEl = document.getElementById("sim-protocol");
  var simRunEl = document.getElementById("sim-run");
  var simResultEl = document.getElementById("sim-result");
  var auditLimitEl = document.getElementById("audit-limit");
  var auditLoadEl = document.getElementById("audit-load");
  var auditVerifyEl = document.getElementById("audit-verify");
  var auditResultEl = document.getElementById("audit-result");
  var auditListEl = document.getElementById("audit-list");

  function showLogin() {
    statusEl.textContent = "You need to sign in to manage Viaduct.";
    signinEl.hidden = false;
    editorEl.hidden = true;
    whoEl.textContent = "";
  }

  function showMessage(text) {
    messageEl.textContent = text;
  }

  function getJSON(path) {
    return fetch(path, { headers: { "Accept": "application/json" }, credentials: "same-origin" });
  }

  async function load() {
    try {
      var meRes = await getJSON("/admin/api/me");
      if (meRes.status === 401) { showLogin(); return; }
      if (!meRes.ok) {
        statusEl.textContent = "Signed in, but this account has no access.";
        return;
      }
      var me = await meRes.json();
      csrf = me.csrf_token;
      signinEl.hidden = true;
      statusEl.textContent = "Signed in.";
      whoEl.textContent = (me.email || me.name || me.subject) + " - roles: " + me.roles.join(", ");
      var polRes = await getJSON("/admin/api/policies");
      if (polRes.status === 401) { showLogin(); return; }
      if (!polRes.ok) {
        var err = await polRes.json().catch(function () { return {}; });
        statusEl.textContent = err.error || "Access is denied.";
        return;
      }
      var policies = await polRes.json();
      policyEl.value = JSON.stringify(policies, null, 2);
      editorEl.hidden = false;
    } catch (e) {
      statusEl.textContent = "Could not load the admin console.";
    }
  }

  saveEl.addEventListener("click", async function () {
    showMessage("");
    var body = policyEl.value;
    try {
      JSON.parse(body);
    } catch (e) {
      showMessage("Invalid JSON: " + e.message);
      return;
    }
    try {
      var res = await fetch("/admin/api/policies", {
        method: "PUT",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "Accept": "application/json",
          "X-CSRF-Token": csrf
        },
        body: body
      });
      var data = await res.json().catch(function () { return {}; });
      if (!res.ok) {
        showMessage("Save failed: " + (data.error || res.status));
        return;
      }
      policyEl.value = JSON.stringify(data, null, 2);
      showMessage("Policy saved.");
    } catch (e) {
      showMessage("Save failed: network error.");
    }
  });

  simRunEl.addEventListener("click", async function () {
    simResultEl.textContent = "";
    simResultEl.className = "";
    var subjects = simSubjectsEl.value.split(",").map(function (s) {
      return s.trim();
    }).filter(function (s) {
      return s.length > 0;
    });
    var host = simHostEl.value.trim();
    var ip = simIPEl.value.trim();
    var port = Number(simPortEl.value.trim());
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      simResultEl.textContent = "Port must be a whole number from 1 to 65535.";
      return;
    }
    if (!host && !ip) {
      simResultEl.textContent = "Enter a host or an IP address.";
      return;
    }
    var payload = { subjects: subjects, host: host, port: port, protocol: simProtocolEl.value };
    if (ip) { payload.ip = ip; }
    try {
      var res = await fetch("/admin/api/policies/check", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "Accept": "application/json",
          "X-CSRF-Token": csrf
        },
        body: JSON.stringify(payload)
      });
      var data = await res.json().catch(function () { return {}; });
      if (!res.ok) {
        simResultEl.textContent = "Check failed: " + (data.error || res.status);
        return;
      }
      var decision = data.decision || {};
      var target = (host || ip) + ":" + port + " " + payload.protocol;
      if (decision.allow) {
        simResultEl.className = "allow";
        simResultEl.textContent = "Allowed: " + (decision.reason || "matched allow rule") +
          (decision.rule_id ? " (rule " + decision.rule_id + ")" : "") + " for " + target + ".";
      } else {
        simResultEl.className = "deny";
        simResultEl.textContent = "Denied: " + (decision.reason || "no matching rule") + " for " + target + ".";
      }
    } catch (e) {
      simResultEl.textContent = "Check failed: network error.";
    }
  });

  auditLoadEl.addEventListener("click", async function () {
    auditResultEl.textContent = "";
    while (auditListEl.firstChild) { auditListEl.removeChild(auditListEl.firstChild); }
    var limit = Number(auditLimitEl.value.trim());
    if (!Number.isInteger(limit) || limit < 1 || limit > 200) {
      auditResultEl.textContent = "Events must be a whole number from 1 to 200.";
      return;
    }
    try {
      var res = await getJSON("/admin/api/audit?limit=" + limit);
      if (res.status === 401) { showLogin(); return; }
      var data = await res.json().catch(function () { return {}; });
      if (!res.ok) {
        auditResultEl.textContent = "Audit read failed: " + (data.error || res.status);
        return;
      }
      if (!data.events || !data.events.length) {
        auditResultEl.textContent = "No audit events.";
        return;
      }
      auditResultEl.textContent = "Showing " + data.events.length + " of " + data.total + " events (newest first).";
      data.events.forEach(function (ev) {
        var parts = [];
        if (ev.time) { parts.push(ev.time); }
        if (ev.event) { parts.push(ev.event); }
        if (ev.outcome) { parts.push(ev.outcome); }
        if (ev.actor) { parts.push("actor=" + ev.actor); }
        if (ev.role) { parts.push("role=" + ev.role); }
        if (ev.node) { parts.push("node=" + ev.node); }
        if (ev.remote) { parts.push("remote=" + ev.remote); }
        if (ev.detail) { parts.push("detail=" + ev.detail); }
        var li = document.createElement("li");
        li.textContent = parts.join(" | ");
        if (ev.outcome === "denied" || ev.outcome === "failed") { li.className = "audit-bad"; }
        auditListEl.appendChild(li);
      });
    } catch (e) {
      auditResultEl.textContent = "Audit read failed: network error.";
    }
  });

  auditVerifyEl.addEventListener("click", async function () {
    auditResultEl.textContent = "";
    while (auditListEl.firstChild) { auditListEl.removeChild(auditListEl.firstChild); }
    try {
      var res = await getJSON("/admin/api/audit/verify");
      if (res.status === 401) { showLogin(); return; }
      var data = await res.json().catch(function () { return {}; });
      if (!res.ok) {
        auditResultEl.textContent = "Verification failed: " + (data.error || res.status);
        return;
      }
      var lines = [data.ok ? "Audit chain OK." : "Audit chain FAILED."];
      (data.segments || []).forEach(function (seg) {
        var text = seg.name + ": ";
        if (!seg.present) {
          text += seg.error || "not present";
        } else if (seg.ok) {
          text += "ok (" + seg.entries + " entries, head " + String(seg.head || "").slice(0, 16) + "...)";
        } else {
          text += "FAILED: " + (seg.error || "invalid");
        }
        lines.push(text);
      });
      auditResultEl.textContent = lines.join(" ");
      auditResultEl.className = data.ok ? "allow" : "deny";
      (data.segments || []).forEach(function (seg) {
        var li = document.createElement("li");
        li.textContent = seg.name + ": " + (seg.ok ? "ok" : (seg.error || "failed"));
        auditListEl.appendChild(li);
      });
    } catch (e) {
      auditResultEl.textContent = "Verification failed: network error.";
    }
  });

  breakGlassSubmitEl.addEventListener("click", async function () {
    breakGlassResultEl.textContent = "";
    var token = breakGlassTokenEl.value.trim();
    if (!token) {
      breakGlassResultEl.textContent = "Enter a break-glass token.";
      return;
    }
    try {
      var res = await fetch("/admin/break-glass", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", "Accept": "application/json" },
        body: JSON.stringify({ token: token })
      });
      var data = await res.json().catch(function () { return {}; });
      breakGlassTokenEl.value = "";
      if (!res.ok) {
        breakGlassResultEl.textContent = data.error || "Break-glass sign-in failed.";
        return;
      }
      breakGlassResultEl.textContent = "Break-glass token accepted.";
      await load();
    } catch (e) {
      breakGlassTokenEl.value = "";
      breakGlassResultEl.textContent = "Break-glass sign-in failed: network error.";
    }
  });

  logoutEl.addEventListener("click", async function () {
    try {
      await fetch("/admin/logout", {
        method: "POST",
        credentials: "same-origin",
        headers: { "X-CSRF-Token": csrf }
      });
    } finally {
      window.location.reload();
    }
  });

  load();
})();
`

const consoleCSS = `:root { color-scheme: light dark; }
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
  line-height: 1.5;
  background: #0f172a;
  color: #e2e8f0;
}
main { max-width: 920px; margin: 0 auto; padding: 2rem 1.25rem 4rem; }
h1 { font-size: 1.6rem; margin: 0 0 0.5rem; }
h2 { font-size: 1.15rem; margin: 1.5rem 0 0.25rem; }
.muted { color: #94a3b8; margin-top: 0; }
.button, button {
  display: inline-block;
  border: 0;
  border-radius: 8px;
  padding: 0.65rem 1rem;
  background: #38bdf8;
  color: #082f49;
  font-weight: 600;
  font-size: 0.95rem;
  text-decoration: none;
  cursor: pointer;
}
button.secondary { background: #334155; color: #e2e8f0; }
.row { display: flex; gap: 0.75rem; margin-top: 0.75rem; flex-wrap: wrap; }
label { display: block; font-size: 0.85rem; color: #94a3b8; margin-top: 0.75rem; }
input, select {
  display: block;
  width: 100%;
  margin-top: 0.25rem;
  border-radius: 8px;
  border: 1px solid #334155;
  background: #020617;
  color: #e2e8f0;
  padding: 0.6rem 0.75rem;
  font-size: 0.95rem;
}
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 0 0.9rem; }
.allow { color: #4ade80; font-weight: 600; }
.deny { color: #f87171; font-weight: 600; }
textarea {
  width: 100%;
  min-height: 55vh;
  border-radius: 8px;
  border: 1px solid #334155;
  background: #020617;
  color: #e2e8f0;
  padding: 0.9rem;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.9rem;
  tab-size: 2;
}
#message { margin-top: 0.75rem; color: #fbbf24; }
.audit-list {
  margin: 0.75rem 0 0;
  padding-left: 1.25rem;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.82rem;
  overflow-wrap: anywhere;
}
.audit-list li { margin-bottom: 0.35rem; }
.audit-bad { color: #f87171; }
[hidden] { display: none !important; }
`
