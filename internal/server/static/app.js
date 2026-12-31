(() => {
  "use strict";

  const state = {
    report: null,
    activeTab: "findings",
    sevFilter: "",
    catFilter: "",
    search: "",
    activeHistoryId: null,
    allowPrivateMode: false,
  };

  const $ = (id) => document.getElementById(id);

  const el = {
    form: $("scan-form"),
    url: $("target-url"),
    scanBtn: $("scan-btn"),
    scanBtnLabel: $("scan-btn-label"),
    banner: $("status-banner"),
    optionsPanel: $("options-panel"),
    btnOptions: $("btn-options"),
    optTimeout: $("opt-timeout"),
    optRedirects: $("opt-redirects"),
    optAllowPrivate: $("opt-allow-private"),
    privateHint: $("private-hint"),
    policyPill: $("policy-pill"),
    versionPill: $("version-pill"),
    emptyState: $("empty-state"),
    reportView: $("report-view"),
    reportTarget: $("report-target"),
    reportMeta: $("report-meta"),
    noticesArea: $("notices-area"),
    findingsList: $("findings-list"),
    findingSearch: $("finding-search"),
    categoryFilter: $("category-filter"),
    clearFilters: $("btn-clear-filters"),
    headersWrap: $("headers-table-wrap"),
    tlsContent: $("tls-content"),
    cookiesContent: $("cookies-content"),
    redirectsContent: $("redirects-content"),
    rawJson: $("raw-json"),
    historyList: $("history-list"),
    historyCount: $("history-count"),
  };

  function make(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined) continue;
        if (k === "class") node.className = v;
        else if (k === "text") node.textContent = String(v);
        else if (k === "dataset") Object.assign(node.dataset, v);
        else node.setAttribute(k, String(v));
      }
    }
    if (Array.isArray(children)) {
      for (const c of children) {
        if (c !== null && c !== undefined) {
          node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
        }
      }
    }
    return node;
  }

  function showBanner(msg, type = "info") {
    el.banner.textContent = msg;
    el.banner.className = `banner banner-${type}`;
    el.banner.hidden = false;
  }

  function hideBanner() {
    el.banner.hidden = true;
    el.banner.textContent = "";
  }

  async function initHealth() {
    try {
      const res = await fetch("/api/health");
      if (!res.ok) return;
      const data = await res.json();
      el.versionPill.textContent = `v${data.version || "1.0.0"}`;
      state.allowPrivateMode = Boolean(data.allow_private_mode);
      if (state.allowPrivateMode) {
        el.policyPill.textContent = "PRIVATE-IP: LAB OPT-IN";
        el.policyPill.classList.add("pill-warn");
        el.optAllowPrivate.disabled = false;
        el.privateHint.textContent = "Enabled for authorized local/lab targets";
      } else {
        el.policyPill.textContent = "PRIVATE-IP GUARD: ON";
        el.optAllowPrivate.disabled = true;
        el.optAllowPrivate.checked = false;
      }
      if (data.default_redirects !== undefined) {
        el.optRedirects.value = String(data.default_redirects);
      }
    } catch {
      // Ignore health check errors during startup.
    }
  }

  async function refreshHistory() {
    try {
      const res = await fetch("/api/history");
      if (!res.ok) return;
      const data = await res.json();
      const items = Array.isArray(data.items) ? data.items : [];
      el.historyCount.textContent = String(items.length);
      el.historyList.innerHTML = "";
      if (items.length === 0) {
        el.historyList.appendChild(make("div", { class: "history-empty", text: "Scans run in this session appear here." }));
        return;
      }
      for (const item of items) {
        const btn = make("button", {
          type: "button",
          class: `history-item${state.activeHistoryId === item.id ? " active" : ""}`,
        }, [
          make("div", { class: "history-url", text: item.target_url, title: item.target_url }),
          make("div", { class: "history-meta" }, [
            make("span", { text: `${item.counts ? item.counts.total : 0} findings` }),
            make("span", { class: "mono", text: `${item.duration_ms || 0}ms` }),
          ]),
        ]);
        btn.addEventListener("click", () => loadHistoryItem(item.id));
        el.historyList.appendChild(btn);
      }
    } catch {
      // Ignore transient errors.
    }
  }

  async function loadHistoryItem(id) {
    try {
      const res = await fetch(`/api/history/${encodeURIComponent(id)}`);
      if (!res.ok) {
        showBanner("Could not load saved scan report.", "error");
        return;
      }
      const report = await res.json();
      state.activeHistoryId = id;
      hideBanner();
      renderReport(report);
      refreshHistory();
    } catch (err) {
      showBanner(`Failed to load report: ${err.message}`, "error");
    }
  }

  async function loadDemoReport() {
    hideBanner();
    try {
      const res = await fetch("/api/sample");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const report = await res.json();
      state.activeHistoryId = null;
      renderReport(report);
      showBanner("Loaded bundled demo report (generated locally against an ephemeral HTTP->HTTPS test server).", "info");
      refreshHistory();
    } catch (err) {
      showBanner(`Failed to load demo report: ${err.message}`, "error");
    }
  }

  async function runScan(e) {
    e.preventDefault();
    const target = el.url.value.trim();
    if (!target) return;

    hideBanner();
    el.scanBtn.disabled = true;
    el.scanBtnLabel.textContent = "Scanning...";
    const started = Date.now();
    const timer = setInterval(() => {
      const sec = ((Date.now() - started) / 1000).toFixed(1);
      el.scanBtnLabel.textContent = `Scanning ${sec}s`;
    }, 100);

    try {
      const maxRedirects = Number.parseInt(el.optRedirects.value, 10);
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: target,
          timeout: el.optTimeout.value,
          max_redirects: Number.isNaN(maxRedirects) ? 10 : maxRedirects,
          allow_private: Boolean(el.optAllowPrivate.checked && state.allowPrivateMode),
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        showBanner(data.error || `Scan failed (HTTP ${res.status})`, "error");
        return;
      }
      state.activeHistoryId = res.headers.get("X-GoSentinel-Scan-ID");
      renderReport(data);
      refreshHistory();
    } catch (err) {
      showBanner(`Network error while running scan: ${err.message}`, "error");
    } finally {
      clearInterval(timer);
      el.scanBtn.disabled = false;
      el.scanBtnLabel.textContent = "Run Audit";
    }
  }

  function renderReport(report) {
    state.report = report;
    state.sevFilter = "";
    state.catFilter = "";
    state.search = "";
    el.findingSearch.value = "";
    el.categoryFilter.value = "";

    el.emptyState.hidden = true;
    el.reportView.hidden = false;

    const target = report.target || {};
    const meta = report.metadata || {};
    const http = report.http || {};
    const summary = report.summary || {};

    el.reportTarget.textContent = target.input_url || "Target";
    const metaParts = [];
    if (target.final_url && target.final_url !== target.input_url) {
      metaParts.push(`Final: ${target.final_url}`);
    }
    if (meta.duration_ms !== undefined) metaParts.push(`${meta.duration_ms} ms`);
    if (meta.completed_at) metaParts.push(new Date(meta.completed_at).toLocaleString());
    if (report.schema_version) metaParts.push(`Schema v${report.schema_version}`);
    el.reportMeta.textContent = metaParts.join("  ·  ");

    $("kpi-critical").textContent = String(summary.critical || 0);
    $("kpi-high").textContent = String(summary.high || 0);
    $("kpi-medium").textContent = String(summary.medium || 0);
    $("kpi-low").textContent = String(summary.low || 0);
    $("kpi-info").textContent = String(summary.informational || 0);
    $("kpi-status").textContent = http.status_code ? String(http.status_code) : "N/A";
    $("kpi-https").textContent = target.https_available ? "HTTPS OK" : "No HTTPS";
    $("tab-count-findings").textContent = String(summary.total || 0);
    $("tab-count-cookies").textContent = String(Array.isArray(report.cookies) ? report.cookies.length : 0);

    updateSeverityButtonState();
    renderNotices(report);
    renderFindings();
    renderHeaders(report);
    renderTLS(report);
    renderCookies(report);
    renderRedirects(report);
    el.rawJson.textContent = JSON.stringify(report, null, 2);
  }

  function renderNotices(report) {
    el.noticesArea.innerHTML = "";
    if (Array.isArray(report.errors) && report.errors.length > 0) {
      const ul = make("ul", { class: "notice-list" }, report.errors.map((e) =>
        make("li", { text: `[${e.component}] ${e.target ? e.target + ": " : ""}${e.message}` })
      ));
      el.noticesArea.appendChild(make("div", { class: "notice-box" }, [
        make("strong", { text: "Scan errors encountered:" }),
        ul,
      ]));
    }
    if (Array.isArray(report.skipped_checks) && report.skipped_checks.length > 0) {
      const ul = make("ul", { class: "notice-list" }, report.skipped_checks.map((s) =>
        make("li", { text: `[${s.component}] ${s.reason}` })
      ));
      el.noticesArea.appendChild(make("div", { class: "notice-box skip" }, [
        make("strong", { text: "Skipped checks:" }),
        ul,
      ]));
    }
  }

  function renderFindings() {
    el.findingsList.innerHTML = "";
    const all = state.report && Array.isArray(state.report.findings) ? state.report.findings : [];
    const q = state.search.trim().toLowerCase();

    const filtered = all.filter((f) => {
      if (state.sevFilter && f.severity !== state.sevFilter) return false;
      if (state.catFilter && f.category !== state.catFilter) return false;
      if (q) {
        const hay = `${f.id} ${f.rule_id} ${f.title} ${f.category} ${f.description} ${f.evidence}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    el.clearFilters.hidden = !(state.sevFilter || state.catFilter || q);

    if (all.length === 0) {
      el.findingsList.appendChild(make("div", { class: "card", text: "No findings were generated for the checks that completed." }));
      return;
    }
    if (filtered.length === 0) {
      el.findingsList.appendChild(make("div", { class: "card", text: "No findings match the current filters." }));
      return;
    }

    filtered.forEach((f, idx) => {
      const body = make("div", { class: "finding-body", hidden: idx !== 0 }, [
        fRow("Affected URL", make("span", { class: "mono", text: f.affected_url || "—" })),
        fRow("Confidence", f.confidence || "—"),
        fRow("Description", f.description || "—"),
        fRow("Evidence", make("div", { class: "f-evidence", text: f.evidence || "—" })),
        fRow("Impact", f.impact || "—"),
        fRow("Remediation", f.remediation || "—"),
        Array.isArray(f.references) && f.references.length > 0
          ? fRow("References", make("div", { class: "f-refs" }, f.references.map((url) =>
              make("a", { href: url, target: "_blank", rel: "noopener noreferrer", text: url })
            )))
          : null,
      ]);

      const btn = make("button", {
        type: "button",
        class: "finding-summary",
        "aria-expanded": idx === 0 ? "true" : "false",
      }, [
        make("span", { class: `sev-badge ${f.severity}`, text: f.severity }),
        make("span", { class: "finding-id", text: `${f.id} · ${f.rule_id}` }),
        make("span", { class: "finding-title", text: f.title }),
        make("span", { class: "finding-cat", text: f.category }),
      ]);

      btn.addEventListener("click", () => {
        const nextHidden = !body.hidden;
        body.hidden = nextHidden;
        btn.setAttribute("aria-expanded", String(!nextHidden));
      });

      el.findingsList.appendChild(make("div", { class: "finding-card" }, [btn, body]));
    });
  }

  function fRow(label, content) {
    return make("div", { class: "f-row" }, [
      make("div", { class: "f-lbl", text: label }),
      make("div", { class: "f-val" }, [content]),
    ]);
  }

  function renderHeaders(report) {
    const sh = (report.http && report.http.security_headers) || {};
    const keys = [
      "strict_transport_security",
      "content_security_policy",
      "x_content_type_options",
      "x_frame_options",
      "referrer_policy",
      "permissions_policy",
      "cross_origin_opener_policy",
      "cross_origin_resource_policy",
      "cross_origin_embedder_policy",
    ];
    const rows = keys.map((k) => {
      const entry = sh[k] || { name: k, present: false };
      return make("tr", null, [
        make("td", { class: "mono", text: entry.name || k }),
        make("td", null, [
          make("span", {
            class: `pill ${entry.present ? "pill-pass" : "pill-fail"}`,
            text: entry.present ? "Present" : "Missing",
          }),
        ]),
        make("td", { class: "mono", text: entry.present ? (entry.value || "") : "—" }),
      ]);
    });

    el.headersWrap.innerHTML = "";
    el.headersWrap.appendChild(make("table", null, [
      make("thead", null, [make("tr", null, [
        make("th", { text: "Header" }),
        make("th", { text: "Status" }),
        make("th", { text: "Observed Value" }),
      ])]),
      make("tbody", null, rows),
    ]));
  }

  function renderTLS(report) {
    el.tlsContent.innerHTML = "";
    const tls = report.tls || {};
    if (!tls.checked) {
      el.tlsContent.appendChild(make("div", { class: "card", text: "TLS inspection was skipped for this target." }));
      return;
    }

    const cert = tls.certificate;
    const summaryCard = make("div", { class: "card" }, [
      make("h3", { class: "card-title", text: "Observed Handshake & Trust Status" }),
      make("div", { class: "kv-grid" }, [
        kv("Endpoint", tls.checked_url || "—"),
        kv("HTTPS Available", tls.available ? "Yes" : "No"),
        kv("Observed Protocol", tls.observed_protocol || "—"),
        kv("Observed Cipher", `${tls.observed_cipher_suite || "—"}${tls.cipher_insecure ? " (insecure)" : ""}`),
        kv("Chain Verified", tls.chain_verified ? "Yes" : "No"),
        kv("Hostname Valid", tls.hostname_valid ? "Yes" : "No"),
        kv("Inspection Mode", tls.inspection_mode || "—"),
        kv("Self-Signed", tls.self_signed ? "Yes" : "No"),
      ]),
      tls.verification_error
        ? make("div", { class: "notice-box", style: "margin-top:12px;margin-bottom:0" }, [
            make("strong", { text: "Verification error: " }),
            make("span", { class: "mono", text: tls.verification_error }),
          ])
        : null,
    ]);
    el.tlsContent.appendChild(summaryCard);

    if (cert) {
      el.tlsContent.appendChild(make("div", { class: "card" }, [
        make("h3", { class: "card-title", text: "Peer Leaf Certificate" }),
        make("div", { class: "kv-grid" }, [
          kv("Subject", cert.subject || "—"),
          kv("Issuer", cert.issuer || "—"),
          kv("Valid From", cert.not_before ? new Date(cert.not_before).toUTCString() : "—"),
          kv("Valid Until", cert.not_after ? `${new Date(cert.not_after).toUTCString()} (${cert.days_remaining}d left)` : "—"),
          kv("Public Key", `${cert.public_key_algorithm || "—"} (${cert.public_key_bits || 0} bits)`),
          kv("Signature Algorithm", cert.signature_algorithm || "—"),
          kv("DNS SANs", Array.isArray(cert.dns_names) && cert.dns_names.length ? cert.dns_names.join(", ") : "—"),
          kv("Chain Length", String(cert.chain_length || 0)),
        ]),
      ]));
    }

    if (Array.isArray(tls.not_tested) && tls.not_tested.length > 0) {
      el.tlsContent.appendChild(make("div", { class: "card" }, [
        make("h3", { class: "card-title", text: "Not Tested by Single Passive Handshake" }),
        make("ul", { class: "not-tested-list" }, tls.not_tested.map((nt) => make("li", { text: nt }))),
      ]));
    }
  }

  function kv(k, v) {
    return make("div", null, [
      make("div", { class: "kv-k", text: k }),
      make("div", { class: "kv-v", text: v }),
    ]);
  }

  function renderCookies(report) {
    el.cookiesContent.innerHTML = "";
    const cookies = Array.isArray(report.cookies) ? report.cookies : [];
    if (cookies.length === 0) {
      el.cookiesContent.appendChild(make("div", { class: "card", text: "No Set-Cookie headers were returned by the inspected response." }));
      return;
    }

    const rows = cookies.map((c) => make("tr", null, [
      make("td", { class: "mono", text: c.name }),
      make("td", null, [make("span", { class: `pill ${c.secure ? "pill-pass" : "pill-fail"}`, text: c.secure ? "Yes" : "No" })]),
      make("td", null, [make("span", { class: `pill ${c.http_only ? "pill-pass" : "pill-fail"}`, text: c.http_only ? "Yes" : "No" })]),
      make("td", { class: "mono", text: c.same_site_explicit ? c.same_site : "omitted" }),
      make("td", { text: c.session_cookie ? "Session" : (c.has_max_age ? `Max-Age: ${c.max_age}s` : (c.expires || "Persistent")) }),
      make("td", { text: c.likely_sensitive ? "Likely sensitive" : "General" }),
    ]));

    el.cookiesContent.appendChild(make("div", { class: "notice-box skip", text: "Cookie values are intentionally redacted during parsing and are never stored or displayed." }));
    el.cookiesContent.appendChild(make("div", { class: "table-wrap" }, [
      make("table", null, [
        make("thead", null, [make("tr", null, [
          make("th", { text: "Name" }),
          make("th", { text: "Secure" }),
          make("th", { text: "HttpOnly" }),
          make("th", { text: "SameSite" }),
          make("th", { text: "Lifetime" }),
          make("th", { text: "Heuristic" }),
        ])]),
        make("tbody", null, rows),
      ]),
    ]));
  }

  function renderRedirects(report) {
    el.redirectsContent.innerHTML = "";
    const r = report.redirects || {};

    el.redirectsContent.appendChild(make("div", { class: "card" }, [
      make("h3", { class: "card-title", text: "HTTP / HTTPS Behavior" }),
      make("div", { class: "kv-grid" }, [
        kv("HTTP -> HTTPS Redirect", r.http_redirects_to_https ? "Yes" : "No"),
        kv("HTTP Probe Status", r.http_status_code ? String(r.http_status_code) : "Not reached / skipped"),
        kv("Redirect Loop", r.redirect_loop ? "Detected" : "No"),
        kv("Scheme Downgrade", r.scheme_downgrade ? "Detected" : "No"),
        kv("Limit Exceeded", r.limit_exceeded ? "Yes" : "No"),
        kv("Final URL", r.final_url || "—"),
      ]),
    ]));

    const chain = Array.isArray(r.target_chain) ? r.target_chain : [];
    if (chain.length > 0) {
      el.redirectsContent.appendChild(make("div", { class: "card" }, [
        make("h3", { class: "card-title", text: "Target Redirect Chain" }),
        make("div", { class: "hop-list" }, chain.map((hop, i) =>
          make("div", { class: "hop" }, [
            make("span", { text: `${i + 1}.` }),
            make("span", { class: "hop-code", text: String(hop.status_code) }),
            make("span", { text: hop.url }),
            hop.location ? make("span", { text: `-> ${hop.location}` }) : make("span", { class: "pill pill-pass", text: "final" }),
          ])
        )),
      ]));
    }
  }

  function updateSeverityButtonState() {
    document.querySelectorAll("button.kpi[data-sev]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.sev === state.sevFilter);
    });
  }

  function setTab(name) {
    state.activeTab = name;
    document.querySelectorAll(".tab").forEach((t) => {
      const active = t.dataset.tab === name;
      t.classList.toggle("active", active);
      t.setAttribute("aria-selected", String(active));
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.hidden = p.id !== `panel-${name}`;
    });
  }

  // Event bindings
  el.form.addEventListener("submit", runScan);
  $("btn-demo").addEventListener("click", loadDemoReport);
  $("empty-demo-btn").addEventListener("click", loadDemoReport);
  $("btn-example").addEventListener("click", () => {
    el.url.value = "https://example.com";
    el.url.focus();
  });

  el.btnOptions.addEventListener("click", () => {
    const nextHidden = !el.optionsPanel.hidden;
    el.optionsPanel.hidden = nextHidden;
    el.btnOptions.setAttribute("aria-expanded", String(!nextHidden));
  });

  document.querySelectorAll(".tab").forEach((t) => {
    t.addEventListener("click", () => setTab(t.dataset.tab));
  });

  document.querySelectorAll("button.kpi[data-sev]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.sevFilter = state.sevFilter === btn.dataset.sev ? "" : btn.dataset.sev;
      updateSeverityButtonState();
      setTab("findings");
      renderFindings();
    });
  });

  el.findingSearch.addEventListener("input", () => {
    state.search = el.findingSearch.value;
    renderFindings();
  });
  el.categoryFilter.addEventListener("change", () => {
    state.catFilter = el.categoryFilter.value;
    renderFindings();
  });
  el.clearFilters.addEventListener("click", () => {
    state.sevFilter = "";
    state.catFilter = "";
    state.search = "";
    el.findingSearch.value = "";
    el.categoryFilter.value = "";
    updateSeverityButtonState();
    renderFindings();
  });

  $("btn-copy-json").addEventListener("click", async () => {
    if (!state.report) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(state.report, null, 2));
      showBanner("Copied JSON report to clipboard.", "info");
    } catch {
      showBanner("Clipboard unavailable; use Download JSON or open the JSON tab.", "error");
    }
  });

  $("btn-download-json").addEventListener("click", () => {
    if (!state.report) return;
    const blob = new Blob([JSON.stringify(state.report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "gosentinel-report.json";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  });

  $("theme-toggle").addEventListener("click", () => {
    const html = document.documentElement;
    const next = html.getAttribute("data-theme") === "dark" ? "light" : "dark";
    html.setAttribute("data-theme", next);
  });

  initHealth();
  refreshHistory();
})();
