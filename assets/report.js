(function () {
  "use strict";
  var root = document.documentElement;
  root.classList.add("js");
  var $ = function (sel, el) { return (el || document).querySelector(sel); };
  var $$ = function (sel, el) { return Array.prototype.slice.call((el || document).querySelectorAll(sel)); };

  // Theme: follow the system until the reader picks one.
  var themeBtn = $("#theme");
  function currentTheme() {
    return root.getAttribute("data-theme") || (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  }
  try {
    var saved = localStorage.getItem("shipshape-theme");
    if (saved === "dark" || saved === "light") root.setAttribute("data-theme", saved);
  } catch (e) { /* storage unavailable: keep the system theme */ }
  // The button says what it will do; its visible word stays at the start of its name.
  function labelTheme() {
    if (themeBtn) themeBtn.setAttribute("aria-label", "Theme: switch to " + (currentTheme() === "dark" ? "light" : "dark"));
  }
  if (themeBtn) {
    labelTheme();
    themeBtn.addEventListener("click", function () {
      var next = currentTheme() === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem("shipshape-theme", next); } catch (e) { /* ignore */ }
      labelTheme();
    });
    var scheme = window.matchMedia("(prefers-color-scheme: dark)");
    if (scheme.addEventListener) scheme.addEventListener("change", labelTheme);
  }
  var printBtn = $("#print");
  if (printBtn) printBtn.addEventListener("click", function () { window.print(); });

  // Findings filter
  var search = $("#q");
  var catSel = $("#f-cat");
  var repoSel = $("#f-repo");
  var chips = $$(".chip[data-sev]");
  var findings = $$(".finding");
  var shown = $("#shown");
  var none = $("#none");
  // Expand all / Collapse all: the label says what a click does, so it carries no pressed state.
  var expanded = false;

  function apply() {
    var q = search ? search.value.trim().toLowerCase() : "";
    var sevs = chips.filter(function (c) { return c.getAttribute("aria-pressed") === "true"; }).map(function (c) { return c.dataset.sev; });
    var cat = catSel ? catSel.value : "";
    var repo = repoSel ? repoSel.value : "";
    var visible = 0;
    findings.forEach(function (f) {
      var ok = (!sevs.length || sevs.indexOf(f.dataset.sev) !== -1) &&
        (!cat || f.dataset.cat === cat) &&
        (!repo || (" " + f.dataset.repos + " ").indexOf(" " + repo + " ") !== -1) &&
        (!q || (f.dataset.text || "").indexOf(q) !== -1);
      f.classList.toggle("hidden", !ok);
      if (ok) visible++;
      // Inside a finding, show only the picked repository's rows (organization-level rows stay).
      var hiddenRows = 0;
      $$("tr[data-repo]", f).forEach(function (tr) {
        var r = tr.getAttribute("data-repo");
        var hide = !!repo && r !== "" && r !== repo;
        tr.classList.toggle("hidden", hide);
        if (hide) hiddenRows++;
      });
      var others = $(".others", f);
      if (others) {
        others.textContent = hiddenRows ? hiddenRows + (hiddenRows === 1 ? " row for another repository is" : " rows for other repositories are") + " hidden by the repository filter." : "";
        others.classList.toggle("hidden", !hiddenRows);
      }
    });
    var filtered = q || sevs.length || cat || repo;
    $$(".group").forEach(function (g) {
      var n = $$(".finding:not(.hidden)", g).length;
      // A match inside a collapsed group would otherwise be invisible.
      if (filtered && n > 0 && g.tagName === "DETAILS") g.open = true;
      var count = $(".gcount", g);
      if (count) count.textContent = String(n);
      g.classList.toggle("hidden", n === 0);
    });
    if (shown) shown.textContent = filtered ? visible + " of " + findings.length + " checks" : findings.length + " checks";
    if (none) none.classList.toggle("hidden", visible !== 0);
    var clear = $("#clear");
    if (clear) clear.classList.toggle("hidden", !filtered);
    // Filtering can open or hide findings, so the toggle starts over.
    var toggle = $("#expand");
    if (toggle && filtered) { expanded = false; toggle.textContent = "Expand all"; }
  }

  function setFilter(kind, value) {
    if (search) search.value = "";
    chips.forEach(function (c) { c.setAttribute("aria-pressed", kind === "sev" && c.dataset.sev === value ? "true" : "false"); });
    if (catSel) catSel.value = kind === "cat" ? value : "";
    if (repoSel) repoSel.value = kind === "repo" ? value : "";
    apply();
  }

  if (search) search.addEventListener("input", apply);
  if (catSel) catSel.addEventListener("change", apply);
  if (repoSel) repoSel.addEventListener("change", apply);
  chips.forEach(function (c) {
    c.addEventListener("click", function () {
      c.setAttribute("aria-pressed", c.getAttribute("aria-pressed") === "true" ? "false" : "true");
      apply();
    });
  });
  var clearBtn = $("#clear");
  // The button hides itself, so focus goes to the search box instead of dropping to the page.
  if (clearBtn) clearBtn.addEventListener("click", function () { setFilter("", ""); if (search) search.focus(); });

  // Links elsewhere in the report that jump to a filtered findings list.
  $$("[data-filter]").forEach(function (a) {
    a.addEventListener("click", function () {
      setFilter(a.dataset.filter, a.dataset.value);
    });
  });
  // Links to one finding open it.
  $$("a[data-open]").forEach(function (a) {
    a.addEventListener("click", function () {
      setFilter("", "");
      var target = document.getElementById(a.dataset.open);
      if (!target) return;
      var group = target.closest("details.group");
      if (group) group.open = true;
      target.open = true;
    });
  });

  var expand = $("#expand");
  if (expand) {
    expand.addEventListener("click", function () {
      var open = !expanded;
      expanded = open;
      expand.textContent = open ? "Collapse all" : "Expand all";
      if (open) $$("details.group").forEach(function (g) { g.open = true; });
      $$(".finding:not(.hidden)").forEach(function (f) { f.open = open; });
    });
  }

  // Sortable tables
  $$("table[data-sortable]").forEach(function (table) {
    var body = table.tBodies[0];
    $$("thead th", table).forEach(function (th, index) {
      var btn = $("button", th);
      if (!btn) return;
      btn.addEventListener("click", function () {
        var asc = th.getAttribute("aria-sort") !== "ascending";
        $$("thead th", table).forEach(function (o) { o.removeAttribute("aria-sort"); });
        th.setAttribute("aria-sort", asc ? "ascending" : "descending");
        var rows = $$("tr", body);
        rows.sort(function (a, b) {
          var x = a.cells[index], y = b.cells[index];
          var xv = x.dataset.sort !== undefined ? x.dataset.sort : x.textContent.trim().toLowerCase();
          var yv = y.dataset.sort !== undefined ? y.dataset.sort : y.textContent.trim().toLowerCase();
          var numeric = /^-?\d+(\.\d+)?$/;
          var cmp = (numeric.test(xv) && numeric.test(yv)) ? parseFloat(xv) - parseFloat(yv) : String(xv).localeCompare(String(yv));
          return asc ? cmp : -cmp;
        });
        rows.forEach(function (r) { body.appendChild(r); });
      });
    });
  });

  // Highlight the section being read in the side navigation.
  var links = $$(".side a");
  if ("IntersectionObserver" in window && links.length) {
    var byId = {};
    links.forEach(function (a) { byId[a.getAttribute("href").slice(1)] = a; });
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (!e.isIntersecting) return;
        links.forEach(function (a) { a.classList.remove("on"); a.removeAttribute("aria-current"); });
        var link = byId[e.target.id];
        if (link) { link.classList.add("on"); link.setAttribute("aria-current", "true"); }
      });
    }, { rootMargin: "-20% 0px -70% 0px" });
    $$("main > section").forEach(function (s) { io.observe(s); });
  }

  // Print the whole report, as report.pdf does: filters off, the collapsed groups open, and every
  // finding that failed or could not be assessed, and every attack path, expanded. Afterwards the screen is put back.
  var beforePrint = null;
  window.addEventListener("beforeprint", function () {
    if (beforePrint) return;
    beforePrint = {
      q: search ? search.value : "",
      sevs: chips.map(function (c) { return c.getAttribute("aria-pressed"); }),
      cat: catSel ? catSel.value : "",
      repo: repoSel ? repoSel.value : "",
      opened: []
    };
    setFilter("", "");
    $$('details.group, .finding[data-status="fail"], .finding[data-status="unknown"], details.path').forEach(function (d) {
      if (!d.open) { d.open = true; beforePrint.opened.push(d); }
    });
  });
  window.addEventListener("afterprint", function () {
    var saved = beforePrint;
    if (!saved) return;
    beforePrint = null;
    if (search) search.value = saved.q;
    chips.forEach(function (c, i) { c.setAttribute("aria-pressed", saved.sevs[i]); });
    if (catSel) catSel.value = saved.cat;
    if (repoSel) repoSel.value = saved.repo;
    apply();
    saved.opened.forEach(function (d) { d.open = false; });
  });

  // A link straight to one finding or attack path (report.html#f-SEC-004, #p-PATH-001) opens it.
  function openFromHash() {
    var target = location.hash ? document.getElementById(location.hash.slice(1)) : null;
    if (!target || !(target.classList.contains("finding") || target.classList.contains("path"))) return;
    var group = target.closest("details.group");
    if (group) group.open = true;
    target.open = true;
    target.scrollIntoView();
  }
  window.addEventListener("hashchange", openFromHash);

  apply();
  openFromHash();
})();
