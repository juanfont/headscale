// Headscale admin console. Plain DOM, no framework, no build step.
// Every value from the API reaches the page through text nodes or
// attributes set with setAttribute, never through innerHTML.
"use strict";

const meta = (n) => document.querySelector(`meta[name="${n}"]`).content;
const CSRF = meta("csrf-token");
const EMAIL = meta("user-email");
const NAME = meta("user-name");
const SERVER_URL = meta("server-url");
const EXIT_ROUTES = ["0.0.0.0/0", "::/0"];

const $main = document.getElementById("main");
const $dialog = document.getElementById("dialog");

// ---------- DOM helpers ----------

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else if (k === "value") el.value = v;
    else if (k === "checked") el.checked = !!v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat(Infinity)) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : String(c));
  }
  return el;
}

// replaceChildren would print a null or false child as text.
function render(...kids) {
  $main.replaceChildren(...kids.flat(Infinity).filter((k) => k != null && k !== false));
}

function toast(msg, isError) {
  const t = h("div", { class: "toast" + (isError ? " error" : ""), role: isError ? "alert" : "status" }, msg);
  document.getElementById("toasts").append(t);
  setTimeout(() => t.remove(), isError ? 7000 : 3500);
}

async function copy(text, what) {
  try {
    await navigator.clipboard.writeText(text);
    toast(`Copied ${what || text}`);
  } catch {
    toast("Copy failed: the browser refused clipboard access", true);
  }
}

const dateFmt = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
const relFmt = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });

function fmtDate(iso) {
  return iso ? dateFmt.format(new Date(iso)) : "—";
}

function rel(iso) {
  if (!iso) return "—";
  const s = (new Date(iso) - Date.now()) / 1000;
  const units = [
    ["year", 31536000],
    ["month", 2592000],
    ["week", 604800],
    ["day", 86400],
    ["hour", 3600],
    ["minute", 60],
  ];
  for (const [u, n] of units) if (Math.abs(s) >= n) return relFmt.format(Math.round(s / n), u);
  return s < 0 ? "just now" : "in a moment";
}

function daysFromNow(days) {
  return new Date(Date.now() + days * 86400000).toISOString();
}

// ---------- API ----------

class ApiError extends Error {
  constructor(status, data) {
    super(problemText(status, data));
    this.status = status;
    this.data = data;
  }
}

function problemText(status, d) {
  if (d && typeof d === "object") {
    let s = d.detail || d.title || `Request failed (${status})`;
    const errs = (d.errors || []).filter((e) => e.message);
    if (errs.length)
      s += " " + errs.map((e) => (e.location ? e.location.replace(/^body\./, "") + ": " : "") + e.message).join("; ");
    return s;
  }
  return typeof d === "string" && d.trim() ? d.trim() : `Request failed (${status})`;
}

async function api(method, path, body, headers) {
  const opts = {
    method,
    credentials: "same-origin",
    headers: { "X-CSRF-Token": CSRF, Accept: "application/json", ...headers },
  };
  if (body !== undefined) {
    opts.body = JSON.stringify(body);
    opts.headers["Content-Type"] = method === "PATCH" ? "application/merge-patch+json" : "application/json";
  }
  const r = await fetch("/admin/api" + path, opts);
  if (r.status === 401) {
    location.assign("/admin");
    throw new ApiError(401, "Your session expired. Log in again.");
  }
  if (r.status === 204) return null;
  const ct = r.headers.get("Content-Type") || "";
  const data = ct.includes("json") ? await r.json() : await r.text();
  if (!r.ok) throw new ApiError(r.status, data);
  return data;
}

async function listAll(path, key) {
  let out = [];
  let tok = "";
  do {
    const q = `${path}${path.includes("?") ? "&" : "?"}pageSize=1000${tok ? "&pageToken=" + encodeURIComponent(tok) : ""}`;
    const d = await api("GET", q);
    out = out.concat(d[key] || []);
    tok = d.nextPageToken || "";
  } while (tok);
  return out;
}

// A node write names the revision it saw, so it never overwrites a change
// made since the page loaded.
const ifMatch = (n) => ({ "If-Match": `"${n.revision}"` });

// ---------- Dialogs and menus ----------

function openDialog({ title, desc, body, submit, danger, onSubmit, cancel = "Cancel", wide }) {
  const err = h("div", { class: "alert alert-error", role: "alert", hidden: true });
  const btn = submit
    ? h("button", { type: "submit", class: "btn " + (danger ? "btn-danger" : "btn-primary") }, submit)
    : null;
  const form = h(
    "form",
    { method: "dialog", novalidate: true },
    h("div", { class: "dlg-head" }, h("h2", { id: "dlg-title" }, title), desc ? h("p", null, desc) : null),
    h("div", { class: "dlg-body" }, err, body),
    h(
      "div",
      { class: "dlg-foot" },
      h("button", { type: "button", class: "btn", onclick: () => $dialog.close() }, submit ? cancel : "Close"),
      btn,
    ),
  );
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!onSubmit) return $dialog.close();
    btn.disabled = true;
    err.hidden = true;
    try {
      if ((await onSubmit(form)) !== false) $dialog.close();
    } catch (ex) {
      err.textContent = ex.message;
      err.hidden = false;
    } finally {
      btn.disabled = false;
    }
  });
  $dialog.style.width = wide ? "min(720px, calc(100vw - 32px))" : "";
  $dialog.setAttribute("aria-labelledby", "dlg-title");
  $dialog.replaceChildren(form);
  $dialog.showModal();
  const first = form.querySelector(".dlg-body input:not([type=hidden]), .dlg-body select, .dlg-body textarea");
  (first || btn || form.querySelector("button")).focus();
  return form;
}

function confirmDialog(title, desc, submit, action) {
  openDialog({ title, desc, body: null, submit, danger: true, onSubmit: action });
}

let openMenu = null;
function closeMenu() {
  if (!openMenu) return;
  openMenu.menu.hidden = true;
  openMenu.btn.setAttribute("aria-expanded", "false");
  openMenu = null;
}
document.addEventListener("click", (e) => {
  if (openMenu && !openMenu.menu.contains(e.target) && e.target !== openMenu.btn) closeMenu();
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && openMenu) {
    const b = openMenu.btn;
    closeMenu();
    b.focus();
  }
});
// A row menu is fixed to the viewport, so it cannot follow its button.
window.addEventListener("resize", closeMenu);
document.addEventListener(
  "scroll",
  (e) => {
    if (openMenu && !openMenu.menu.contains(e.target)) closeMenu();
  },
  true,
);

// The table scrolls sideways and would clip a menu positioned inside it, so
// the menu is fixed to the viewport: below its button, or above if it does
// not fit there.
function placeMenu(menu, btn) {
  const r = btn.getBoundingClientRect();
  const below = r.bottom + 6;
  const fits = below + menu.offsetHeight <= window.innerHeight - 8;
  menu.style.top = `${fits ? below : Math.max(8, r.top - 6 - menu.offsetHeight)}px`;
  menu.style.right = `${document.documentElement.clientWidth - r.right}px`;
}

function menuKeys(e) {
  if (e.key === "Tab") return closeMenu();
  const items = [...e.currentTarget.querySelectorAll("button")];
  const i = items.indexOf(document.activeElement);
  const next = { ArrowDown: i + 1, ArrowUp: i - 1, Home: 0, End: -1 }[e.key];
  if (next === undefined) return;
  e.preventDefault();
  items.at(next % items.length).focus();
}

// items: [label, fn, {danger}] or "-" for a divider.
function rowMenu(label, items) {
  const menu = h(
    "div",
    { class: "menu row-menu", role: "menu", "aria-label": `Actions for ${label}`, hidden: true, onkeydown: menuKeys },
    items.filter(Boolean).map((it) =>
      it === "-"
        ? h("hr")
        : h(
            "button",
            {
              type: "button",
              role: "menuitem",
              class: it[2]?.danger ? "danger" : null,
              onclick: () => {
                closeMenu();
                btn.focus();
                it[1]();
              },
            },
            it[0],
          ),
    ),
  );
  const btn = h(
    "button",
    {
      type: "button",
      class: "btn-icon",
      "aria-haspopup": "menu",
      "aria-expanded": "false",
      "aria-label": `Actions for ${label}`,
      title: "Actions",
    },
    "⋯",
  );
  btn.addEventListener("click", () => {
    const wasOpen = openMenu?.btn === btn;
    closeMenu();
    if (wasOpen) return;
    menu.hidden = false;
    placeMenu(menu, btn);
    btn.setAttribute("aria-expanded", "true");
    openMenu = { menu, btn };
    menu.querySelector("button")?.focus({ preventScroll: true });
  });
  return h("td", { class: "menu-cell" }, btn, menu);
}

function pageHead(title, desc, ...actions) {
  return h(
    "div",
    { class: "page-head" },
    h("div", null, h("h1", null, title), h("p", null, desc)),
    actions.length ? h("div", { class: "actions" }, actions) : null,
  );
}

function table(headers, rows, emptyText) {
  return h(
    "div",
    { class: "card table-wrap" },
    h(
      "table",
      null,
      h(
        "thead",
        null,
        h(
          "tr",
          null,
          headers.map((x) => (typeof x === "string" ? h("th", { scope: "col" }, x) : x)),
        ),
      ),
      h(
        "tbody",
        null,
        rows.length ? rows : h("tr", null, h("td", { colspan: headers.length, class: "empty" }, emptyText)),
      ),
    ),
  );
}

function field(labelText, input, hint) {
  const id = input.id || "f-" + Math.random().toString(36).slice(2);
  input.id = id;
  return h(
    "div",
    { class: "field" },
    h("label", { for: id }, labelText),
    input,
    hint ? h("div", { class: "hint" }, hint) : null,
  );
}

function checkbox(name, title, sub, checked) {
  return h(
    "label",
    { class: "check" },
    h("input", { type: "checkbox", name, checked }),
    h("span", null, title, sub ? h("small", null, sub) : null),
  );
}

function searchBox(placeholder, onInput) {
  return h(
    "div",
    { class: "search" },
    h("input", {
      type: "search",
      placeholder,
      "aria-label": placeholder,
      oninput: (e) => onInput(e.target.value.trim().toLowerCase()),
    }),
  );
}

const ownerText = (o) => (o?.user ? o.user.loginName || o.user.name : (o?.tags || []).join(", "));
const ownerNode = (o) =>
  o?.user
    ? h("span", null, o.user.loginName || o.user.name)
    : h(
        "span",
        { class: "badges" },
        (o?.tags || []).map((t) => h("span", { class: "badge tag" }, t)),
      );

// ---------- Machines ----------

async function renderMachines() {
  const nodes = await listAll("/nodes", "nodes");
  nodes.sort((a, b) => a.name.localeCompare(b.name));
  const count = h("span", { class: "count" });

  const rows = nodes.map((n) => ({
    n,
    text: [n.name, n.hostname, ownerText(n.owner), n.os, n.clientVersion, ...n.addresses].join(" ").toLowerCase(),
    tr: machineRow(n),
  }));
  const t = table(
    [
      "Machine",
      h("th", { scope: "col", class: "col-hide-sm" }, "Addresses"),
      h("th", { scope: "col", class: "col-hide-sm" }, "Version"),
      "Last seen",
      h("th"),
    ],
    rows.map((r) => r.tr),
    "No machines yet. Add a device to get started.",
  );

  const filter = (q) => {
    let shown = 0;
    for (const r of rows) {
      const hide = q && !r.text.includes(q);
      r.tr.hidden = hide;
      if (!hide) shown++;
    }
    count.textContent = q
      ? `${shown} of ${nodes.length} machines`
      : `${nodes.length} machine${nodes.length === 1 ? "" : "s"}`;
  };
  filter("");

  const pending = nodes.filter((n) => !n.approved).length;
  render(
    pageHead(
      "Machines",
      "Manage the devices connected to your tailnet.",
      h("button", { class: "btn btn-primary", onclick: addDeviceDialog }, "Add device"),
    ),
    pending
      ? h(
          "div",
          { class: "alert alert-warn" },
          `${pending} machine${pending === 1 ? " needs" : "s need"} approval before ${pending === 1 ? "it" : "they"} can reach the tailnet.`,
        )
      : null,
    h("div", { class: "toolbar" }, searchBox("Search by name, owner, address, OS or version", filter), count),
    t,
  );
}

function machineBadges(n) {
  const b = [];
  const adv = n.advertisedRoutes || [];
  const en = new Set(n.enabledRoutes || []);
  if (!n.approved) b.push(["Needs approval", "warn"]);
  if (n.expired) b.push(["Expired", "red"]);
  else if (!n.expiry) b.push(["Expiry disabled", ""]);
  if (adv.some((r) => EXIT_ROUTES.includes(r)))
    b.push(EXIT_ROUTES.some((r) => en.has(r)) ? ["Exit node", "blue"] : ["Exit node pending", "warn"]);
  const subnets = adv.filter((r) => !EXIT_ROUTES.includes(r));
  if (subnets.length) b.push(subnets.every((r) => en.has(r)) ? ["Subnets", "blue"] : ["Subnets pending", "warn"]);
  if (n.ephemeral) b.push(["Ephemeral", ""]);
  if (n.updateAvailable) b.push(["Update available", "green"]);
  if (n.problems?.length) b.push(["Issues: " + n.problems.join(", "), "warn"]);
  return b.map(([t, c]) => h("span", { class: "badge" + (c ? " badge-" + c : "") }, t));
}

function machineRow(n) {
  const id = encodeURIComponent(n.id);
  const reload = () => renderMachines().catch(showError);
  const run = async (fn, ok) => {
    try {
      await fn();
      toast(ok);
      reload();
    } catch (e) {
      toast(e.message, true);
    }
  };
  const routable = n.advertisedRoutes?.length || n.enabledRoutes?.length;

  return h(
    "tr",
    null,
    h(
      "td",
      null,
      h(
        "div",
        { class: "cell-title" },
        h("button", { type: "button", class: "link", onclick: () => machineDetails(n) }, n.name),
      ),
      h("div", { class: "cell-sub" }, ownerNode(n.owner)),
      h("div", { class: "badges" }, machineBadges(n)),
    ),
    h(
      "td",
      { class: "col-hide-sm" },
      n.addresses.map((a) =>
        h("div", null, h("button", { type: "button", class: "addr", title: "Copy", onclick: () => copy(a) }, a)),
      ),
    ),
    h(
      "td",
      { class: "col-hide-sm" },
      h("div", null, n.clientVersion || "—"),
      h("div", { class: "cell-sub" }, n.os || ""),
    ),
    h(
      "td",
      null,
      n.connectedToControl
        ? h("span", null, h("span", { class: "dot on" }), "Connected")
        : h("span", { title: fmtDate(n.lastSeen) }, h("span", { class: "dot" }), rel(n.lastSeen)),
    ),
    rowMenu(n.name, [
      !n.approved && [
        "Approve",
        () => run(() => api("PUT", `/nodes/${id}/approval`, { approved: true }, ifMatch(n)), `Approved ${n.name}`),
      ],
      ["View details", () => machineDetails(n)],
      "-",
      ["Edit machine name…", () => renameMachine(n)],
      routable && ["Edit route settings…", () => editRoutes(n)],
      ["Edit ACL tags…", () => editTags(n)],
      !n.expired && "-",
      n.expiry &&
        !n.expired && [
          "Disable key expiry",
          () =>
            run(() => api("PATCH", `/nodes/${id}`, { expiry: null }, ifMatch(n)), `Key expiry disabled for ${n.name}`),
        ],
      !n.expired && [
        "Expire key…",
        () =>
          confirmDialog(
            `Expire the key of ${n.name}?`,
            "The machine is logged out and must re-authenticate to reconnect.",
            "Expire key",
            async () => {
              await api("PATCH", `/nodes/${id}`, { expiry: "now" }, ifMatch(n));
              toast(`Expired ${n.name}`);
              reload();
            },
          ),
      ],
      "-",
      [
        "Remove…",
        () =>
          confirmDialog(
            `Remove ${n.name}?`,
            "The machine is removed from the tailnet. It must be added again to reconnect. This cannot be undone.",
            "Remove machine",
            async () => {
              await api("DELETE", `/nodes/${id}`, undefined, ifMatch(n));
              toast(`Removed ${n.name}`);
              reload();
            },
          ),
        { danger: true },
      ],
    ]),
  );
}

function machineDetails(n) {
  const row = (k, v) => [
    h("dt", null, k),
    h("dd", null, v == null || v === "" || (Array.isArray(v) && !v.length) ? "—" : v),
  ];
  const list = (a) => (a?.length ? a.map((x) => h("div", { class: "mono" }, x)) : null);
  openDialog({
    title: n.name,
    desc: n.fqdn || n.hostname,
    wide: true,
    body: h(
      "dl",
      { class: "kv" },
      row("Owner", ownerNode(n.owner)),
      row("Created by", n.createdBy?.loginName),
      row("Status", n.connectedToControl ? "Connected" : `Last seen ${rel(n.lastSeen)}`),
      row("Approved", n.approved ? "Yes" : "No — waiting for an admin"),
      row("Addresses", list(n.addresses)),
      row("Hostname", n.hostname),
      row("OS", n.os),
      row("Client version", n.clientVersion),
      row("Key expiry", n.expiry ? `${fmtDate(n.expiry)} (${rel(n.expiry)})` : "Disabled"),
      row("Created", fmtDate(n.created)),
      row("Registered with", n.registerMethod),
      row("Ephemeral", n.ephemeral ? "Yes" : "No"),
      row("Advertised routes", list(n.advertisedRoutes)),
      row("Approved routes", list(n.enabledRoutes)),
      row("Serving routes", list(n.servingRoutes)),
      row("Problems", list(n.problems)),
      row("Machine key", h("span", { class: "mono" }, n.machineKey)),
      row("Node key", h("span", { class: "mono" }, n.nodeKey)),
      row("ID", n.id),
    ),
  });
}

function renameMachine(n) {
  const input = h("input", {
    type: "text",
    name: "name",
    value: n.name,
    maxlength: 63,
    autocomplete: "off",
    spellcheck: "false",
  });
  openDialog({
    title: "Edit machine name",
    desc: "The name is used in MagicDNS and shown across the tailnet.",
    body: field(
      "Machine name",
      input,
      `Lowercase letters, digits and hyphens. Leave empty to use the hostname (${n.hostname}).`,
    ),
    submit: "Update name",
    onSubmit: async () => {
      await api("PATCH", `/nodes/${encodeURIComponent(n.id)}`, { name: input.value.trim() }, ifMatch(n));
      toast("Machine renamed");
      renderMachines().catch(showError);
    },
  });
}

function editRoutes(n) {
  const adv = n.advertisedRoutes || [];
  const en = new Set(n.enabledRoutes || []);
  const subnets = [...new Set([...adv, ...en])].filter((r) => !EXIT_ROUTES.includes(r));
  const isExit = adv.some((r) => EXIT_ROUTES.includes(r));
  const body = h(
    "div",
    null,
    h("h3", { class: "cell-title" }, "Subnet routes"),
    subnets.length
      ? subnets.map((r) =>
          checkbox(
            "route",
            h("span", { class: "mono" }, r),
            adv.includes(r) ? null : "No longer advertised by the machine",
            en.has(r),
          ),
        )
      : h("p", { class: "muted" }, "This machine does not advertise any subnet routes."),
    h("h3", { class: "cell-title" }, "Exit node"),
    isExit
      ? checkbox(
          "exit",
          "Use as exit node",
          "Allow the tailnet to route internet traffic through this machine.",
          EXIT_ROUTES.some((r) => en.has(r)),
        )
      : h("p", { class: "muted" }, "This machine is not advertising itself as an exit node."),
  );
  openDialog({
    title: "Edit route settings",
    desc: `Approve the routes ${n.name} offers to the tailnet.`,
    body,
    submit: "Save",
    onSubmit: async (form) => {
      const routes = [...form.querySelectorAll("input[name=route]")]
        .map((c, i) => (c.checked ? subnets[i] : null))
        .filter(Boolean);
      if (form.querySelector("input[name=exit]")?.checked) routes.push(...EXIT_ROUTES);
      await api("PUT", `/nodes/${encodeURIComponent(n.id)}/routes`, { routes }, ifMatch(n));
      toast("Routes updated");
      renderMachines().catch(showError);
    },
  });
}

async function tagDatalist() {
  const dl = h("datalist", { id: "known-tags" });
  try {
    const tags = await listAll("/tags", "tags");
    dl.append(...tags.map((t) => h("option", { value: t.tag })));
  } catch {
    // Suggestions only.
  }
  return dl;
}

function parseTags(v) {
  return v
    .split(/[\s,]+/)
    .filter(Boolean)
    .map((t) => (t.startsWith("tag:") ? t : "tag:" + t));
}

async function editTags(n) {
  const input = h("input", {
    type: "text",
    name: "tags",
    value: (n.owner?.tags || []).join(", "),
    list: "known-tags",
    autocomplete: "off",
    spellcheck: "false",
    placeholder: "tag:server, tag:prod",
  });
  openDialog({
    title: "Edit ACL tags",
    desc: "Tags give a machine an identity in the access control policy. A tagged machine is owned by its tags, not by a user.",
    body: h(
      "div",
      null,
      field("Tags", input, "Comma separated. Each tag must be listed in tagOwners of the policy. At least one tag."),
      await tagDatalist(),
    ),
    submit: "Save",
    onSubmit: async () => {
      await api("PUT", `/nodes/${encodeURIComponent(n.id)}/tags`, { tags: parseTags(input.value) }, ifMatch(n));
      toast("Tags updated");
      renderMachines().catch(showError);
    },
  });
}

// ---------- Keys ----------

async function authKeyDialog(onDone) {
  const users = await listAll("/users", "users");
  const userSel = h(
    "select",
    { name: "user" },
    users.map((u) => h("option", { value: u.id }, u.loginName || u.name)),
  );
  const tagsIn = h("input", {
    type: "text",
    name: "tags",
    list: "known-tags",
    placeholder: "tag:server",
    autocomplete: "off",
    spellcheck: "false",
  });
  const userField = field("User", userSel, "Machines added with this key are owned by this user.");
  const tagsField = field("Tags", tagsIn, "Machines added with this key are owned by these tags. Comma separated.");
  tagsField.hidden = true;
  const ownerRadio = (v, label, checked) =>
    h(
      "label",
      null,
      h("input", {
        type: "radio",
        name: "owner",
        value: v,
        checked,
        onchange: () => {
          userField.hidden = v !== "user";
          tagsField.hidden = v !== "tags";
        },
      }),
      label,
    );
  const days = h("input", { type: "number", name: "days", min: 1, max: 3650, value: 90 });
  const desc = h("input", { type: "text", name: "description", maxlength: 50, autocomplete: "off" });

  openDialog({
    title: "Generate auth key",
    desc: "Auth keys let a machine join the tailnet without an interactive login.",
    body: h(
      "div",
      null,
      h("label", null, "Owner"),
      h("div", { class: "radio-row" }, ownerRadio("user", "A user", true), ownerRadio("tags", "Tags", false)),
      userField,
      tagsField,
      await tagDatalist(),
      field("Description", desc, "Optional, up to 50 characters."),
      field("Expiration (days)", days, "The key can be used for this many days. Machines added with it stay."),
      checkbox("reusable", "Reusable", "Use this key to add more than one machine."),
      checkbox("ephemeral", "Ephemeral", "Machines are removed shortly after they go offline."),
      checkbox("preapproved", "Pre-approved", "Machines skip device approval."),
    ),
    submit: "Generate key",
    onSubmit: async (form) => {
      const byTags = form.owner.value === "tags";
      const n = parseInt(days.value, 10);
      if (!(n >= 1 && n <= 3650)) throw new Error("Expiration must be between 1 and 3650 days.");
      const body = {
        expiry: daysFromNow(n),
        reusable: form.reusable.checked,
        ephemeral: form.ephemeral.checked,
        preapproved: form.preapproved.checked,
      };
      if (desc.value.trim()) body.description = desc.value.trim();
      if (byTags) {
        body.tags = parseTags(tagsIn.value);
        if (!body.tags.length) throw new Error("Enter at least one tag.");
      } else {
        if (!userSel.value) throw new Error("Create a user first.");
        body.userId = userSel.value;
      }
      const k = await api("POST", "/auth-keys", body);
      showSecret(
        "Auth key generated",
        "Copy this key now. It will not be shown again.",
        k.key,
        `tailscale up --login-server=${SERVER_URL} --auth-key=${k.key}`,
      );
      onDone?.();
      return false;
    },
  });
}

function showSecret(title, desc, secret, command) {
  const input = h("input", { type: "text", readonly: true, value: secret, "aria-label": "Key" });
  openDialog({
    title,
    desc,
    body: h(
      "div",
      null,
      h(
        "div",
        { class: "field secret" },
        input,
        h("button", { type: "button", class: "btn", onclick: () => copy(secret, "key") }, "Copy"),
      ),
      command
        ? h(
            "div",
            { class: "field" },
            h("label", null, "Add a machine with"),
            h("pre", { class: "code" }, command),
            h("button", { type: "button", class: "btn", onclick: () => copy(command, "command") }, "Copy command"),
          )
        : null,
    ),
  });
  input.select();
}

function addDeviceDialog() {
  authKeyDialog(() => renderMachines().catch(showError)).catch(showError);
}

const stateBadge = (s) =>
  h(
    "span",
    { class: "badge " + ({ valid: "badge-green", used: "", expired: "badge-warn", revoked: "badge-red" }[s] || "") },
    s,
  );

async function renderSettings() {
  const [authKeys, apiKeys, version] = await Promise.all([
    listAll("/auth-keys", "authKeys"),
    listAll("/api-keys", "apiKeys"),
    api("GET", "/version").catch(() => null),
  ]);
  const byCreated = (a, b) => (b.created || "").localeCompare(a.created || "");
  authKeys.sort(byCreated);
  apiKeys.sort(byCreated);
  const reload = () => renderSettings().catch(showError);
  const revoke = (kind, path, k) =>
    confirmDialog(
      `Revoke ${kind} ${k.prefix}?`,
      kind === "API key"
        ? "Programs using this key lose access at once."
        : "The key can no longer add machines. Machines already added stay.",
      "Revoke key",
      async () => {
        await api("DELETE", path, undefined);
        toast(`Revoked ${k.prefix}`);
        reload();
      },
    );

  const authRows = authKeys.map((k) =>
    h(
      "tr",
      null,
      h(
        "td",
        null,
        h("div", { class: "mono" }, k.prefix + "…"),
        k.description ? h("div", { class: "cell-sub" }, k.description) : null,
      ),
      h("td", null, ownerNode(k.owner)),
      h(
        "td",
        null,
        h(
          "div",
          { class: "badges" },
          stateBadge(k.state),
          k.reusable && h("span", { class: "badge" }, "Reusable"),
          k.ephemeral && h("span", { class: "badge" }, "Ephemeral"),
          k.preapproved && h("span", { class: "badge" }, "Pre-approved"),
        ),
      ),
      h("td", { class: "col-hide-sm" }, fmtDate(k.created)),
      h("td", null, k.expiry ? h("span", { title: fmtDate(k.expiry) }, rel(k.expiry)) : "Never"),
      k.state === "valid"
        ? rowMenu(k.prefix, [
            ["Revoke…", () => revoke("auth key", `/auth-keys/${encodeURIComponent(k.id)}`, k), { danger: true }],
          ])
        : h("td"),
    ),
  );

  const apiRows = apiKeys.map((k) =>
    h(
      "tr",
      null,
      h("td", null, h("span", { class: "mono" }, k.prefix + "…")),
      h("td", null, stateBadge(k.state)),
      h("td", { class: "col-hide-sm" }, fmtDate(k.created)),
      h("td", null, k.expiry ? h("span", { title: fmtDate(k.expiry) }, rel(k.expiry)) : "Never"),
      h("td", { class: "col-hide-sm" }, k.lastSeen ? rel(k.lastSeen) : "Never"),
      k.state === "valid"
        ? rowMenu(k.prefix, [
            ["Revoke…", () => revoke("API key", `/api-keys/${encodeURIComponent(k.id)}`, k), { danger: true }],
          ])
        : h("td"),
    ),
  );

  const versionRows =
    version && typeof version === "object"
      ? Object.entries(version)
          .filter(([, v]) => v != null && typeof v !== "object")
          .map(([k, v]) => [h("dt", null, k), h("dd", { class: "mono" }, String(v))])
      : [];

  render(
    pageHead("Settings", "Keys and server information for this tailnet."),
    h(
      "section",
      { class: "section" },
      h(
        "div",
        { class: "section-head" },
        h("div", null, h("h2", null, "Auth keys"), h("p", null, "Add machines without an interactive login.")),
        h(
          "button",
          { class: "btn btn-primary", onclick: () => authKeyDialog(reload).catch(showError) },
          "Generate auth key…",
        ),
      ),
      table(
        ["Key", "Owner", "State", h("th", { scope: "col", class: "col-hide-sm" }, "Created"), "Expires", h("th")],
        authRows,
        "No auth keys.",
      ),
    ),
    h(
      "section",
      { class: "section" },
      h(
        "div",
        { class: "section-head" },
        h(
          "div",
          null,
          h("h2", null, "API keys"),
          h("p", null, "Full access to the Headscale API, for the CLI and automation."),
        ),
        h("button", { class: "btn btn-primary", onclick: apiKeyDialog }, "Generate API key…"),
      ),
      table(
        [
          "Key",
          "State",
          h("th", { scope: "col", class: "col-hide-sm" }, "Created"),
          "Expires",
          h("th", { scope: "col", class: "col-hide-sm" }, "Last used"),
          h("th"),
        ],
        apiRows,
        "No API keys.",
      ),
    ),
    versionRows.length
      ? h(
          "section",
          { class: "section" },
          h("div", { class: "section-head" }, h("div", null, h("h2", null, "Server"), h("p", null, SERVER_URL))),
          h("div", { class: "card" }, h("dl", { class: "kv" }, versionRows)),
        )
      : null,
  );
}

function apiKeyDialog() {
  const days = h("input", { type: "number", name: "days", min: 1, max: 3650, value: 90 });
  openDialog({
    title: "Generate API key",
    desc: "An API key has full access to the Headscale API. Store it like a password.",
    body: field("Expiration (days)", days),
    submit: "Generate key",
    onSubmit: async () => {
      const n = parseInt(days.value, 10);
      if (!(n >= 1 && n <= 3650)) throw new Error("Expiration must be between 1 and 3650 days.");
      const k = await api("POST", "/api-keys", { expiry: daysFromNow(n) });
      showSecret(
        "API key generated",
        "Copy this key now. It will not be shown again.",
        k.key,
        `HEADSCALE_CLI_ADDRESS=${SERVER_URL} HEADSCALE_CLI_API_KEY=${k.key} headscale nodes list`,
      );
      renderSettings().catch(showError);
      return false;
    },
  });
}

// ---------- Users ----------

async function renderUsers() {
  const users = await listAll("/users", "users");
  users.sort((a, b) => (a.loginName || a.name).localeCompare(b.loginName || b.name));
  const count = h("span", { class: "count" });
  const reload = () => renderUsers().catch(showError);

  const rows = users.map((u) => {
    const label = u.displayName || u.name || u.loginName;
    const tr = h(
      "tr",
      null,
      h(
        "td",
        null,
        h("div", { class: "cell-title" }, label),
        h("div", { class: "cell-sub" }, u.loginName !== label ? u.loginName : u.email),
      ),
      h(
        "td",
        null,
        h(
          "span",
          { class: "badge" + (u.provider === "oidc" ? " badge-blue" : "") },
          u.provider === "oidc" ? "SSO" : "Local",
        ),
      ),
      h("td", null, String(u.nodeCount)),
      h("td", { class: "col-hide-sm" }, fmtDate(u.created)),
      rowMenu(label, [
        ["Edit user…", () => editUser(u)],
        "-",
        [
          "Delete user…",
          () =>
            confirmDialog(
              `Delete ${label}?`,
              u.nodeCount
                ? `${label} owns ${u.nodeCount} machine${u.nodeCount === 1 ? "" : "s"}. Remove or re-tag them first.`
                : "This cannot be undone.",
              "Delete user",
              async () => {
                await api("DELETE", `/users/${encodeURIComponent(u.id)}`);
                toast(`Deleted ${label}`);
                reload();
              },
            ),
          { danger: true },
        ],
      ]),
    );
    return { tr, text: [u.name, u.displayName, u.email, u.loginName].join(" ").toLowerCase() };
  });

  const filter = (q) => {
    let shown = 0;
    for (const r of rows) {
      r.tr.hidden = !!q && !r.text.includes(q);
      if (!r.tr.hidden) shown++;
    }
    count.textContent = q
      ? `${shown} of ${users.length} users`
      : `${users.length} user${users.length === 1 ? "" : "s"}`;
  };
  filter("");

  render(
    pageHead(
      "Users",
      "Manage the people who own machines in your tailnet. Users signing in with SSO are added automatically.",
      h("button", { class: "btn btn-primary", onclick: () => editUser(null) }, "Add user"),
    ),
    h("div", { class: "toolbar" }, searchBox("Search users", filter), count),
    table(
      ["User", "Provider", "Machines", h("th", { scope: "col", class: "col-hide-sm" }, "Joined"), h("th")],
      rows.map((r) => r.tr),
      "No users yet.",
    ),
  );
}

function editUser(u) {
  const name = h("input", {
    type: "text",
    name: "name",
    value: u?.name || "",
    maxlength: 254,
    autocomplete: "off",
    spellcheck: "false",
    required: true,
  });
  const display = h("input", {
    type: "text",
    name: "displayName",
    value: u?.displayName || "",
    maxlength: 128,
    autocomplete: "off",
  });
  const email = h("input", {
    type: "email",
    name: "email",
    value: u?.email || "",
    maxlength: 254,
    autocomplete: "off",
  });
  openDialog({
    title: u ? "Edit user" : "Add user",
    desc:
      u?.provider === "oidc"
        ? "This user signs in with SSO; the provider may overwrite these fields at the next login."
        : "Local users own machines added with their auth keys or through the CLI.",
    body: h("div", null, field("Username", name), field("Display name", display), field("Email", email)),
    submit: u ? "Save" : "Add user",
    onSubmit: async () => {
      if (!name.value.trim()) throw new Error("Enter a username.");
      const body = { name: name.value.trim(), displayName: display.value.trim(), email: email.value.trim() };
      if (u) await api("PATCH", `/users/${encodeURIComponent(u.id)}`, body);
      else {
        for (const k of ["displayName", "email"]) if (!body[k]) delete body[k];
        await api("POST", "/users", body);
      }
      toast(u ? "User updated" : "User added");
      renderUsers().catch(showError);
    },
  });
}

// ---------- Access controls ----------

let policyDirty = false;
window.addEventListener("beforeunload", (e) => {
  if (policyDirty) e.preventDefault();
});

async function renderACLs() {
  const p = await api("GET", "/policy");
  const fromFile = p.mode === "file";
  const errors = h("div", { class: "alert alert-error", role: "alert", hidden: true });
  const status = h("span", { class: "status" }, p.updated ? `Last saved ${rel(p.updated)}` : "");
  const editor = h("textarea", {
    class: "editor",
    spellcheck: "false",
    "aria-label": "Policy file",
    readonly: fromFile,
    value: p.policy,
  });
  const save = h("button", { class: "btn btn-primary", disabled: true }, "Save");
  const discard = h("button", { class: "btn", disabled: true }, "Discard changes");
  policyDirty = false;

  const setDirty = (d) => {
    policyDirty = d;
    save.disabled = discard.disabled = !d;
    status.textContent = d ? "Unsaved changes" : p.updated ? `Last saved ${rel(p.updated)}` : "";
  };
  editor.addEventListener("input", () => setDirty(editor.value !== p.policy));
  editor.addEventListener("keydown", (e) => {
    if (e.key === "Tab" && !e.shiftKey && !fromFile && !e.ctrlKey && !e.metaKey) {
      e.preventDefault();
      editor.setRangeText("  ", editor.selectionStart, editor.selectionEnd, "end");
      editor.dispatchEvent(new Event("input"));
    }
    if ((e.ctrlKey || e.metaKey) && e.key === "s" && !save.disabled) {
      e.preventDefault();
      save.click();
    }
  });
  discard.addEventListener("click", () => {
    editor.value = p.policy;
    errors.hidden = true;
    setDirty(false);
  });
  save.addEventListener("click", async () => {
    save.disabled = true;
    errors.hidden = true;
    try {
      const r = await api("PUT", "/policy", { policy: editor.value });
      p.policy = editor.value;
      p.updated = r?.updated || new Date().toISOString();
      setDirty(false);
      toast("Policy saved");
    } catch (e) {
      const d = e.data?.details;
      const items = [
        ...(d?.policyErrors || []).map(
          (x) => (x.line ? `Line ${x.line}${x.column ? ":" + x.column : ""}: ` : "") + x.message,
        ),
        ...(d?.failedTests || []).map((x) => "Test failed: " + (typeof x === "string" ? x : JSON.stringify(x))),
      ];
      errors.replaceChildren(
        e.data?.detail || e.message,
        ...(items.length
          ? [
              h(
                "ul",
                null,
                items.map((i) => h("li", null, i)),
              ),
            ]
          : []),
      );
      errors.hidden = false;
      save.disabled = false;
    }
  });

  const reload = h(
    "button",
    {
      class: "btn",
      onclick: async () => {
        try {
          await api("POST", "/policy/reload");
          toast("Policy reloaded from file");
          renderACLs().catch(showError);
        } catch (e) {
          toast(e.message, true);
        }
      },
    },
    "Reload from file",
  );

  render(
    pageHead("Access controls", "Define who can reach what in your tailnet with the policy file (HuJSON)."),
    fromFile
      ? h(
          "div",
          { class: "alert alert-info" },
          `The policy is read from ${p.path} (policy.mode: file). Edit that file on the server, then reload it here.`,
        )
      : null,
    errors,
    editor,
    h("div", { class: "editor-bar" }, status, fromFile ? reload : [discard, save]),
  );
}

// ---------- Shell ----------

const pages = { machines: renderMachines, users: renderUsers, acls: renderACLs, settings: renderSettings };

function showError(e) {
  render(
    h("div", { class: "page-head" }, h("div", null, h("h1", null, "Something went wrong"), h("p", null, e.message))),
    h("button", { class: "btn", onclick: route }, "Try again"),
  );
}

function route() {
  let page = location.pathname.split("/")[2];
  if (!pages[page]) {
    page = "machines";
    history.replaceState(null, "", "/admin/machines");
  }
  for (const a of document.querySelectorAll(".tabs a")) {
    if (a.dataset.page === page) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  document.title = `${document.querySelector(`.tabs a[data-page=${page}]`).textContent} · headscale`;
  closeMenu();
  render(h("div", { class: "loading" }, "Loading…"));
  pages[page]().catch(showError);
}

document.addEventListener("click", (e) => {
  const a = e.target.closest("a[href^='/admin/']");
  if (!a || e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
  if (!pages[a.pathname.split("/")[2]]) return;
  if (policyDirty && !confirm("Discard unsaved policy changes?")) {
    e.preventDefault();
    return;
  }
  e.preventDefault();
  policyDirty = false;
  history.pushState(null, "", a.href);
  route();
  $main.focus();
});
window.addEventListener("popstate", route);

// User menu.
const avatar = document.getElementById("avatar-btn");
const userMenu = document.getElementById("user-menu");
avatar.textContent = (NAME || EMAIL || "?")
  .split(/[\s@.]+/)
  .filter(Boolean)
  .slice(0, 2)
  .map((s) => s[0].toUpperCase())
  .join("");
avatar.addEventListener("click", () => {
  const wasOpen = openMenu?.btn === avatar;
  closeMenu();
  if (wasOpen) return;
  userMenu.hidden = false;
  avatar.setAttribute("aria-expanded", "true");
  openMenu = { menu: userMenu, btn: avatar };
});
document.getElementById("logout-btn").addEventListener("click", async () => {
  await fetch("/admin/logout", { method: "POST", credentials: "same-origin", headers: { "X-CSRF-Token": CSRF } }).catch(
    () => {},
  );
  location.assign("/admin");
});

document.getElementById("tailnet").textContent = new URL(SERVER_URL).host;
api("GET", "/version")
  .then((v) => {
    if (v?.version) document.getElementById("footer").textContent = `headscale ${v.version}`;
  })
  .catch(() => {});

route();
