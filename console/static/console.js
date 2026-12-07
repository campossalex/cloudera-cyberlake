// cyber-console page behaviour, after Streamhouse's sql-editor/static/common.js and
// pipeline.html: the light/dark toggle, the Components menu, SQL highlighting and the
// Explore editor. CodeMirror comes from a CDN; without it, SQL stays plain text and the
// editor a plain textarea.
const $ = id => document.getElementById(id);
const THEME_KEY = "cyberConsole.theme";

// Light/dark toggle (the #theme button). Until it is first clicked the page follows the
// OS setting (live, if the OS switches); a click pins the opposite of what is showing and
// remembers it. The saved choice is applied in <head> (base.html), before first paint.
const darkQuery = matchMedia("(prefers-color-scheme: dark)");
const isDark = () => (document.documentElement.dataset.theme || (darkQuery.matches ? "dark" : "light")) === "dark";
function paintThemeButton() {
  const b = $("theme"); if (!b) return;
  const next = isDark() ? "light" : "dark";
  b.textContent = isDark() ? "☀" : "☾";
  b.title = `Switch to ${next} mode`;
  b.setAttribute("aria-label", `Switch to ${next} mode`);
}

function newMenuOpen(open) {
  $("newList").hidden = !open;
  $("newBtn").setAttribute("aria-expanded", open);
  if (open) $("newList").querySelector("a, button").focus();
}

// Search (the top bar): every object from /api/objects, fetched on first use, filtered as
// you type. ⌘K / Ctrl+K focuses it; arrows move, Enter opens, Escape closes.
let searchIndex = null;
async function searchObjects() {
  if (!searchIndex) {
    try { searchIndex = await (await fetch("/api/objects")).json(); } catch { searchIndex = []; }
  }
  return searchIndex;
}
function searchIcon(kind) {
  const t = document.getElementById("icon-" + kind) || document.getElementById("icon-table");
  return t.innerHTML;
}
async function searchRender() {
  const input = $("search"), list = $("searchResults");
  const q = input.value.trim().toLowerCase();
  const all = await searchObjects();
  const words = q.split(/\s+/).filter(Boolean);
  const hits = all.filter(o => words.every(w => (o.title + " " + o.label + " " + o.name).toLowerCase().includes(w)));
  // Names that start with the query first.
  hits.sort((a, b) => (b.title.toLowerCase().startsWith(q) - a.title.toLowerCase().startsWith(q)));
  list.replaceChildren(...hits.slice(0, 12).map((o, i) => {
    const li = document.createElement("li");
    li.setAttribute("role", "option");
    li.setAttribute("aria-selected", i === 0 ? "true" : "false");
    const a = document.createElement("a");
    a.href = o.href;
    a.innerHTML = searchIcon(o.kind);
    const name = document.createElement("span"); name.textContent = o.title; name.className = o.kind === "rules" ? "" : "mono";
    const kind = document.createElement("small"); kind.textContent = o.label;
    a.append(name, kind); li.append(a);
    return li;
  }));
  if (!hits.length) {
    const li = document.createElement("li"); li.className = "none"; li.textContent = q ? "Nothing matches." : "Nothing to search yet.";
    list.append(li);
  }
  searchOpen(true);
}
function searchOpen(open) {
  $("searchResults").hidden = !open;
  $("search").setAttribute("aria-expanded", open);
}

document.addEventListener("DOMContentLoaded", () => {
  $("theme").onclick = () => {
    const t = isDark() ? "light" : "dark";
    document.documentElement.dataset.theme = t;
    try { localStorage.setItem(THEME_KEY, t); } catch {}
    paintThemeButton();
  };
  darkQuery.addEventListener("change", paintThemeButton);
  paintThemeButton();

  // "+ New": a source or a profile asks for its name, then posts it to the create route.
  $("newBtn").onclick = e => { e.stopPropagation(); newMenuOpen($("newList").hidden); };
  document.addEventListener("click", e => { if (!e.target.closest(".newmenu")) newMenuOpen(false); });
  $("newList").addEventListener("keydown", e => {
    const items = [...$("newList").querySelectorAll("a, button")], i = items.indexOf(document.activeElement);
    if (e.key === "ArrowDown") { e.preventDefault(); items[(i + 1) % items.length].focus(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); items[(i - 1 + items.length) % items.length].focus(); }
    else if (e.key === "Escape") { newMenuOpen(false); $("newBtn").focus(); }
  });
  for (const b of document.querySelectorAll("[data-new]")) {
    b.onclick = () => {
      newMenuOpen(false);
      $("newForm").action = b.dataset.new;
      $("newDialogTitle").textContent = b.dataset.newTitle;
      $("newForm").reset();
      $("newDialog").showModal();
    };
  }

  // Collapse the sidebar to icons, remembered.
  $("collapse").onclick = () => {
    const root = document.documentElement, collapsed = root.dataset.sidebar !== "collapsed";
    if (collapsed) root.dataset.sidebar = "collapsed"; else delete root.dataset.sidebar;
    try { localStorage.setItem("cyberConsole.sidebar", collapsed ? "collapsed" : "open"); } catch {}
  };

  const search = $("search");
  search.addEventListener("focus", searchRender);
  search.addEventListener("input", searchRender);
  search.addEventListener("keydown", e => {
    const items = [...$("searchResults").querySelectorAll("li[role=option]")];
    const i = items.findIndex(li => li.getAttribute("aria-selected") === "true");
    const select = j => items.forEach((li, k) => li.setAttribute("aria-selected", k === j ? "true" : "false"));
    if (e.key === "ArrowDown" && items.length) { e.preventDefault(); select((i + 1) % items.length); }
    else if (e.key === "ArrowUp" && items.length) { e.preventDefault(); select((i - 1 + items.length) % items.length); }
    else if (e.key === "Enter" && items[Math.max(i, 0)]) { e.preventDefault(); location.href = items[Math.max(i, 0)].querySelector("a").href; }
    else if (e.key === "Escape") { searchOpen(false); search.blur(); }
  });
  document.addEventListener("click", e => { if (!e.target.closest(".search")) searchOpen(false); });
  document.addEventListener("keydown", e => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); search.focus(); search.select(); }
  });
  const kbd = document.querySelector(".search kbd");
  if (kbd && !/Mac|iPhone|iPad/.test(navigator.platform)) kbd.textContent = "Ctrl K";

  // Favourites (the ★ on Home's rows): kept in this browser; favourites go first in Recents.
  const FAV_KEY = "cyberConsole.favs";
  const favs = () => { try { return new Set(JSON.parse(localStorage.getItem(FAV_KEY) || "[]")); } catch { return new Set(); } };
  function paintFavs() {
    const f = favs();
    for (const li of document.querySelectorAll(".obj[data-key]")) {
      const on = f.has(li.dataset.key);
      li.classList.toggle("is-fav", on);
      const b = li.querySelector(".fav");
      b.setAttribute("aria-pressed", on);
      b.title = on ? "Remove from favourites" : "Add to favourites";
    }
    const recents = $("recents");
    if (recents) recents.prepend(...[...recents.querySelectorAll(".obj.is-fav")]);
  }
  document.addEventListener("click", e => {
    const b = e.target.closest("[data-fav]"); if (!b) return;
    const f = favs(), k = b.dataset.fav;
    f.has(k) ? f.delete(k) : f.add(k);
    try { localStorage.setItem(FAV_KEY, JSON.stringify([...f])); } catch {}
    paintFavs();
  });
  paintFavs();

  // Repeatable rows (attributes, rules, profiles): a button data-add-row="<kind>" clones
  // <template data-row-template="<kind>"> with the next index in place of __i__, appends it
  // to <tbody data-rows="<kind>">, and raises the hidden count input the server loops to.
  // An added row's × button removes it again (saved rows keep their Delete checkbox).
  document.addEventListener("click", e => {
    const add = e.target.closest("[data-add-row]");
    if (add) {
      const kind = add.dataset.addRow;
      const tpl = document.querySelector(`template[data-row-template="${kind}"]`);
      const body = document.querySelector(`tbody[data-rows="${kind}"]`);
      const count = document.querySelector(`input[data-row-count="${kind}"]`);
      const i = Number(count.value);
      body.insertAdjacentHTML("beforeend", tpl.innerHTML.replaceAll("__i__", String(i)));
      count.value = String(i + 1);
      body.lastElementChild.querySelector("input:not([type=checkbox]), select")?.focus();
      return;
    }
    const remove = e.target.closest("[data-remove-row]");
    if (remove) remove.closest("tr").remove();
  });

  // Tabs: <div role="tablist" data-tabs="<key>"> of buttons role="tab" aria-controls="<panel>",
  // panels role="tabpanel". All panels stay in the page (one form saves them all); the open
  // tab comes from the URL hash (#rules), else the last one used for this key, else the first.
  for (const list of document.querySelectorAll('[role="tablist"][data-tabs]')) {
    const tabs = [...list.querySelectorAll('[role="tab"]')];
    const key = "cyberConsole.tab." + list.dataset.tabs;
    const panelOf = t => document.getElementById(t.getAttribute("aria-controls"));
    const show = (tab, remember = true) => {
      for (const t of tabs) {
        const on = t === tab;
        t.setAttribute("aria-selected", on);
        t.tabIndex = on ? 0 : -1;
        panelOf(t).hidden = !on;
      }
      if (remember) {
        try { sessionStorage.setItem(key, tab.id); } catch {}
        history.replaceState(null, "", "#" + tab.id.replace(/^tab-/, ""));
      }
    };
    let saved = null;
    try { saved = sessionStorage.getItem(key); } catch {}
    const fromHash = location.hash && document.getElementById("tab-" + location.hash.slice(1));
    show((tabs.includes(fromHash) && fromHash) || tabs.find(t => t.id === saved) || tabs[0], false);
    list.addEventListener("click", e => { const t = e.target.closest('[role="tab"]'); if (t) show(t); });
    // A link to #<tab> on the page already open switches tabs too (no reload happens).
    addEventListener("hashchange", () => {
      const t = document.getElementById("tab-" + location.hash.slice(1));
      if (tabs.includes(t)) show(t);
    });
    list.addEventListener("keydown", e => {
      const i = tabs.indexOf(document.activeElement);
      const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
      if (i < 0 || next === undefined) return;
      e.preventDefault();
      const t = tabs[(next + tabs.length) % tabs.length];
      t.focus(); show(t);
    });
    // A required field left empty on a hidden tab: open that tab, so the browser can show it.
    document.addEventListener("invalid", e => {
      const panel = e.target.closest('[role="tabpanel"]');
      const tab = panel && tabs.find(t => panelOf(t) === panel);
      if (tab && panel.hidden) show(tab);
    }, true);
  }
  // Tab counts: the filled-in rows of a repeatable table (data-count-of="<kind>"), kept current
  // as rows are typed into, added or removed.
  const recount = () => {
    for (const badge of document.querySelectorAll("[data-count-of]")) {
      const rows = document.querySelectorAll(`tbody[data-rows="${badge.dataset.countOf}"] tr`);
      badge.textContent = [...rows].filter(r => r.querySelector('input[name*="_name_"]')?.value.trim()).length;
    }
  };
  document.addEventListener("input", recount);
  document.addEventListener("click", () => setTimeout(recount));
  const archive = document.querySelector('input[name="archive_enabled"]');
  const archiveBadge = document.querySelector("#tab-archive .count");
  archive?.addEventListener("change", () => {
    archiveBadge.textContent = archive.checked ? "on" : "off";
    archiveBadge.classList.toggle("on", archive.checked);
  });

  if (!window.CodeMirror) return;
  // text/x-sql knows only a few dozen ANSI keywords, so most of Flink's DDL rendered as
  // plain text. Streamhouse's text/x-flinksql (common.js): the same mode, more words.
  // The console's SQL is Flink (jobs) and Trino (tables, Explore); the extra words suit both.
  const base = CodeMirror.resolveMode("text/x-sql");
  const words = s => Object.fromEntries(s.split(" ").map(w => [w, true]));
  CodeMirror.defineMIME("text/x-flinksql", { ...base,
    keywords: { ...base.keywords, ...words(
      "if exists with watermark for interval second seconds minute minutes hour hours day days " +
      "month year to catalog catalogs database databases show tables views functions use reset " +
      "explain describe primary key enforced constraint partitioned partition over range rows " +
      "preceding following current row unbounded lateral unnest system_time of tumble hop " +
      "cumulate session descriptor proctime filter cast coalesce case when then else end " +
      "returns temporary view function load module modules execute statement begin " +
      "full outer left right inner cross natural using except intersect all any some " +
      "max min sum avg first_value last_value row_number rank dense_rank lag lead " +
      "merge matched replace schema metadata virtual") },
    builtin: { ...base.builtin, ...words(
      "string bytes varchar char boolean tinyint smallint int integer bigint float double " +
      "decimal numeric date time timestamp timestamp_ltz array map multiset raw") },
  });
  // Generated SQL, highlighted like the editor (CodeMirror's runMode, as Streamhouse's
  // result panels do).
  for (const pre of document.querySelectorAll("pre.sql")) {
    const text = pre.textContent;
    pre.textContent = "";
    pre.classList.add("cm-s-default");
    CodeMirror.runMode(text, "text/x-flinksql", pre);
  }
  // Explore: a CodeMirror editor over the textarea; ⌘/Ctrl+Enter runs the query.
  const ta = document.querySelector("textarea[data-editor]");
  if (ta) {
    const ed = CodeMirror.fromTextArea(ta, {
      mode: "text/x-flinksql", lineNumbers: true, indentWithTabs: false, smartIndent: true,
      viewportMargin: Infinity,
      extraKeys: { "Cmd-Enter": () => ta.form.requestSubmit(), "Ctrl-Enter": () => ta.form.requestSubmit() },
    });
    ta.form.addEventListener("submit", () => ed.save());
  }
});
