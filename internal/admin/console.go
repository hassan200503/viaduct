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
  var editorEl = document.getElementById("editor");
  var policyEl = document.getElementById("policy");
  var saveEl = document.getElementById("save");
  var logoutEl = document.getElementById("logout");
  var messageEl = document.getElementById("message");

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
[hidden] { display: none !important; }
`
