/* ============================================================================
   VSTD URL Security Scanner — front-end controller.
   Talks to the FastAPI scanner API through the authenticated Flask BFF proxy
   at /api/v1/*. No mock data: every value rendered here comes from the API.
   ========================================================================= */
(function () {
    "use strict";

    var SEV_ORDER = ["Critical", "High", "Medium", "Low", "Informational"];
    // Palette mirrors the design-system severity tokens (vstd.css).
    var SEV_COLOR = {
        Critical: "#9E3B26", High: "#C87960", Medium: "#A9863B",
        Low: "#5C7A5E", Informational: "#3F6E63"
    };
    var CHART = {
        surface: "#FFFDF8", ink2: "#57564F", ink3: "#8B887E",
        grid: "#E7E0D1", forest: "#183D35", font: "'Manrope', system-ui, sans-serif"
    };
    var STATUS_CLASS = {
        completed: "st-completed",
        completed_with_errors: "st-completed_with_errors",
        running: "st-running",
        queued: "st-queued",
        failed: "st-failed",
        cancelled: "st-cancelled"
    };

    // ── tiny helpers ────────────────────────────────────────────────────────
    function qs(sel, root) { return (root || document).querySelector(sel); }
    function qsa(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }

    function esc(s) {
        if (s === null || s === undefined) return "";
        return String(s)
            .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
    }

    // Route notifications through the platform toast (vstd.js) so scanner pages
    // behave exactly like the rest of the console.
    var TOAST_TYPE = { error: "danger", warn: "warning", ok: "success" };
    function toast(message, type) {
        var t = TOAST_TYPE[type] || type || "info";
        if (typeof window.showToast === "function") { window.showToast(message, t); return; }
        if (window.console) { console.log("[toast]", t, message); }
    }

    function qsParam(params) {
        var out = [];
        Object.keys(params || {}).forEach(function (k) {
            var v = params[k];
            if (v !== undefined && v !== null && v !== "") {
                out.push(encodeURIComponent(k) + "=" + encodeURIComponent(v));
            }
        });
        return out.length ? "?" + out.join("&") : "";
    }

    function api(path, opts) {
        opts = opts || {};
        var url = "/api/v1/" + path + (opts.query ? qsParam(opts.query) : "");
        var init = { method: opts.method || "GET", headers: {} };
        if (opts.body !== undefined) {
            init.headers["Content-Type"] = "application/json";
            init.body = JSON.stringify(opts.body);
        }
        return fetch(url, init).then(function (res) {
            return res.text().then(function (text) {
                var data = null;
                try { data = text ? JSON.parse(text) : null; } catch (e) { data = { raw_response: text }; }
                if (!res.ok) {
                    var detail = (data && (data.detail || data.message)) || ("Request failed (" + res.status + ")");
                    throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
                }
                return data;
            });
        });
    }

    function fmtDate(iso) {
        if (!iso) return "—";
        var d = new Date(iso);
        if (isNaN(d.getTime())) return String(iso);
        return d.toLocaleString(undefined, {
            year: "numeric", month: "short", day: "2-digit",
            hour: "2-digit", minute: "2-digit"
        });
    }

    function sevBadge(sev) {
        var key = (sev || "Informational");
        var cls = "sev-" + String(key).toLowerCase();
        return '<span class="badge ' + cls + '">' + esc(key) + "</span>";
    }

    function sevClass(sev) { return "sev-" + String(sev || "Informational").toLowerCase(); }

    function gradeChip(grade) {
        var g = grade || "?";
        return '<span class="grade grade-' + esc(g) + '">' + esc(g) + "</span>";
    }

    function statusBadge(status) {
        var cls = STATUS_CLASS[status] || "";
        var label = String(status || "unknown").replace(/_/g, " ");
        return '<span class="' + cls + '" style="font-weight:600">' + esc(label) + "</span>";
    }

    function riskColor(score) {
        score = Number(score || 0);
        if (score >= 75) return "var(--sev-critical)";
        if (score >= 55) return "var(--sev-high)";
        if (score >= 35) return "var(--sev-medium)";
        return "var(--sev-low)";
    }

    function downloadReport(scanId, fmt) {
        window.location.href = "/security/download/scan/" + scanId + "/" + fmt;
    }

    function reportButtons(scanId) {
        return '<div class="flex" style="gap:6px">'
            + '<button class="btn btn-sm" data-dl="' + scanId + '" data-fmt="pdf"><i class="bi bi-file-earmark-pdf"></i> PDF</button>'
            + '<button class="btn btn-sm" data-dl="' + scanId + '" data-fmt="json"><i class="bi bi-filetype-json"></i> JSON</button>'
            + '<button class="btn btn-sm" data-dl="' + scanId + '" data-fmt="html"><i class="bi bi-filetype-html"></i> HTML</button>'
            + "</div>";
    }

    // Delegate report download buttons across every page.
    document.addEventListener("click", function (ev) {
        var btn = ev.target.closest("[data-dl]");
        if (btn) {
            ev.preventDefault();
            downloadReport(btn.getAttribute("data-dl"), btn.getAttribute("data-fmt"));
        }
    });

    function emptyRow(cols, msg) {
        return '<tr><td colspan="' + cols + '" class="tbl-empty">' + esc(msg || "No data") + "</td></tr>";
    }

    // ── page: dashboard ─────────────────────────────────────────────────────
    function dashboardPage() {
        api("security-dashboard/overview").then(function (data) {
            var m = data.metrics || {};
            var sev = m.severity_distribution || {};

            qs("#kpiUrls").textContent = m.total_urls || 0;
            qs("#kpiScans").textContent = m.total_scans || 0;
            qs("#kpiScore").textContent = (m.overall_security_score != null ? m.overall_security_score : 0);
            qs("#kpiCritical").textContent = sev.Critical || 0;
            qs("#kpiHigh").textContent = sev.High || 0;
            qs("#kpiMedium").textContent = sev.Medium || 0;
            qs("#kpiLow").textContent = sev.Low || 0;

            // severity donut
            var canSeverity = qs("#chartSeverity");
            if (canSeverity && window.Chart) {
                new Chart(canSeverity, {
                    type: "doughnut",
                    data: {
                        labels: SEV_ORDER,
                        datasets: [{
                            data: SEV_ORDER.map(function (s) { return sev[s] || 0; }),
                            backgroundColor: SEV_ORDER.map(function (s) { return SEV_COLOR[s]; }),
                            borderColor: CHART.surface, borderWidth: 2
                        }]
                    },
                    options: {
                        plugins: {
                            legend: {
                                position: "right",
                                labels: { color: CHART.ink2, boxWidth: 12, font: { family: CHART.font } }
                            }
                        },
                        cutout: "62%"
                    }
                });
            }

            // status bar
            var st = data.scan_status || {};
            var canStatus = qs("#chartStatus");
            if (canStatus && window.Chart) {
                var keys = Object.keys(st);
                new Chart(canStatus, {
                    type: "bar",
                    data: {
                        labels: keys.length ? keys.map(function (k) { return k.replace(/_/g, " "); }) : ["no scans"],
                        datasets: [{
                            data: keys.length ? keys.map(function (k) { return st[k]; }) : [0],
                            backgroundColor: CHART.forest, borderRadius: 5
                        }]
                    },
                    options: {
                        plugins: { legend: { display: false } },
                        scales: {
                            x: { ticks: { color: CHART.ink3, font: { family: CHART.font } }, grid: { color: CHART.grid } },
                            y: { ticks: { color: CHART.ink3, font: { family: CHART.font } }, grid: { color: CHART.grid }, beginAtZero: true }
                        }
                    }
                });
            }

            // recent activity
            var act = data.recent_activity || [];
            qs("#activityList").innerHTML = act.length ? act.map(function (a) {
                return '<li><div class="flex-between"><a href="/security/scans/' + a.scan_id + '">Scan #' + a.scan_id + "</a>"
                    + statusBadge(a.status) + "</div>"
                    + '<div class="muted" style="font-size:12px">' + esc(a.scan_type) + " · "
                    + (a.total_findings || 0) + " findings · risk " + (a.risk_score != null ? a.risk_score : 0)
                    + " · " + esc(a.grade || "—") + " · " + fmtDate(a.created_at) + "</div></li>";
            }).join("") : '<li class="muted">No scan activity yet.</li>';

            // most vulnerable domains
            var doms = data.most_vulnerable_domains || [];
            qs("#domainsBody").innerHTML = doms.length ? doms.map(function (d) {
                return "<tr><td class='mono'><a href='/security/urls'>" + esc(d.domain) + "</a></td>"
                    + "<td><span style='color:" + riskColor(d.risk_score) + ";font-family:var(--mono)'>"
                    + (d.risk_score != null ? d.risk_score : 0) + "</span></td>"
                    + "<td>" + gradeChip(d.grade) + "</td>"
                    + "<td class='mono'>" + (d.total_scans || 0) + "</td></tr>";
            }).join("") : emptyRow(4, "No domains scanned yet.");

            // latest reports
            var reps = data.latest_reports || [];
            qs("#reportsList").innerHTML = reps.length ? reps.map(function (r) {
                return "<tr><td class='mono'>#" + r.scan_id + "</td>"
                    + "<td><span class='badge badge-muted'>" + esc(String(r.format).toUpperCase()) + "</span></td>"
                    + "<td class='mono'>" + fmtBytes(r.file_size) + "</td>"
                    + "<td class='muted'>" + fmtDate(r.generated_at) + "</td>"
                    + "<td><button class='btn btn-sm' data-dl='" + r.scan_id + "' data-fmt='" + esc(r.format) + "'>Download</button></td></tr>";
            }).join("") : emptyRow(5, "No reports generated yet.");
        }).catch(function (e) { toast(e.message, "error"); });
    }

    function fmtBytes(n) {
        n = Number(n || 0);
        if (n < 1024) return n + " B";
        if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
        return (n / 1048576).toFixed(2) + " MB";
    }

    // ── page: new scan ──────────────────────────────────────────────────────
    function newScanPage() {
        var form = qs("#scanForm");
        if (!form) return;
        var toolBox = qs("#toolChecks");
        api("security-tools").then(function (data) {
            var tools = data.tools || [];
            toolBox.innerHTML = tools.map(function (t) {
                var installed = t.installed ? "" : ' <span class="badge badge-muted">not installed</span>';
                var kind = t.active ? '<span class="badge badge-warn">active</span>' : '<span class="badge badge-ok">passive</span>';
                return '<label class="check" style="min-width:220px">'
                    + '<input type="checkbox" value="' + esc(t.tool) + '"' + (t.active ? "" : " checked") + ">"
                    + "<span>" + esc(t.tool) + " " + kind + installed
                    + '<br><span class="muted" style="font-size:11.5px">' + esc(t.description || "") + "</span></span></label>";
            }).join("");
        }).catch(function () { toolBox.innerHTML = '<span class="muted">Tool catalogue unavailable.</span>'; });

        form.addEventListener("submit", function (ev) {
            ev.preventDefault();
            var url = qs("#scanUrl").value.trim();
            var scanType = qs("#scanType").value;
            var authorized = qs("#scanAuthorized").checked;
            var selected = qsa("#toolChecks input:checked").map(function (c) { return c.value; });

            if (!url) { toast("Enter a URL to scan.", "warn"); return; }
            if (scanType === "active" && !authorized) {
                toast("Active scanning requires an authorization acknowledgement.", "warn");
                return;
            }
            var btn = qs("#scanSubmit");
            btn.disabled = true;
            btn.innerHTML = '<i class="bi bi-hourglass-split"></i> Submitting…';

            api("url-scans", {
                method: "POST",
                body: { url: url, scan_type: scanType, authorized: authorized, tools: selected.length ? selected : null }
            }).then(function (res) {
                toast(res.message || "Scan queued.", "ok");
                window.location.href = "/security/scans/" + res.scan_id + "/progress";
            }).catch(function (e) {
                toast(e.message, "error");
                btn.disabled = false;
                btn.innerHTML = '<i class="bi bi-radar"></i> Launch scan';
            });
        });

        var typeSel = qs("#scanType");
        var authWrap = qs("#authWrap");
        function syncAuth() { authWrap.style.display = typeSel.value === "active" ? "block" : "none"; }
        typeSel.addEventListener("change", syncAuth);
        syncAuth();

        var urlInput = qs("#scanUrl");
        var params = new URLSearchParams(window.location.search);
        if (params.get("url")) { urlInput.value = params.get("url"); }
    }

    // ── page: live progress ─────────────────────────────────────────────────
    function progressPage() {
        var scanId = window.SEC_PAGE.scanId;
        if (!scanId) return;
        var timer = null;

        function render(st) {
            qs("#progStatus").textContent = String(st.status || "").replace(/_/g, " ");
            qs("#progStatus").className = STATUS_CLASS[st.status] || "";
            var bar = qs("#progBar");
            bar.style.width = (st.progress || 0) + "%";
            qs("#progPlanned").textContent = st.planned_tools || 0;
            qs("#progExecuted").textContent = st.tools_executed || 0;
            qs("#progFailed").textContent = st.tools_failed || 0;
            qs("#progUnavailable").textContent = st.tools_unavailable || 0;
            qs("#progFindings").textContent = st.total_findings || 0;
            qs("#progRisk").textContent = (st.overall_risk_score != null ? st.overall_risk_score : 0);
            qs("#progGrade").innerHTML = st.security_grade ? gradeChip(st.security_grade) : "—";
            qs("#progType").textContent = st.scan_type || "—";
            if (st.error_message) { qs("#progError").textContent = st.error_message; }

            var terminal = ["completed", "completed_with_errors", "failed", "cancelled"].indexOf(st.status) !== -1;
            if (terminal && timer) { clearInterval(timer); timer = null; }
            if (terminal) {
                qs("#progActions").style.display = "block";
                qs("#cancelBtn").style.display = "none";
            }
        }

        function poll() {
            api("url-scans/" + scanId + "/status").then(render).catch(function (e) {
                toast(e.message, "error");
                if (timer) { clearInterval(timer); timer = null; }
            });
        }

        var cancel = qs("#cancelBtn");
        if (cancel) {
            cancel.addEventListener("click", function () {
                cancel.disabled = true;
                api("url-scans/" + scanId + "/cancel", { method: "POST" })
                    .then(function () { toast("Cancellation requested.", "warn"); poll(); })
                    .catch(function (e) { toast(e.message, "error"); cancel.disabled = false; });
            });
        }

        poll();
        timer = setInterval(poll, 2000);
    }

    // ── page: url management ────────────────────────────────────────────────
    function urlsPage() {
        var state = { q: "", risk: "", status: "", sort: "last_scanned", order: "desc" };
        var domainMap = {};

        function load() {
            api("url-inventory", { query: state }).then(function (rows) {
                qs("#urlsBody").innerHTML = rows.length ? rows.map(function (r) {
                    return "<tr>"
                        + "<td class='mono' style='max-width:260px;word-break:break-all'>" + esc(r.normalized_url || r.original_url) + "</td>"
                        + "<td class='mono'>" + esc(r.domain) + "</td>"
                        + "<td class='mono'>" + esc(r.ip_address || "—") + "</td>"
                        + "<td class='muted'>" + fmtDate(r.last_scanned_at) + "</td>"
                        + "<td class='mono'>" + (r.total_scans || 0) + "</td>"
                        + "<td class='mono' style='color:var(--sev-critical)'>" + (r.critical_count || 0) + "</td>"
                        + "<td class='mono' style='color:var(--sev-high)'>" + (r.high_count || 0) + "</td>"
                        + "<td class='mono' style='color:var(--sev-medium)'>" + (r.medium_count || 0) + "</td>"
                        + "<td class='mono' style='color:" + riskColor(r.overall_risk_score) + "'>" + (r.overall_risk_score || 0) + "</td>"
                        + "<td>" + statusBadge(r.scan_status) + "</td>"
                        + "<td>" + gradeChip(r.security_grade) + "</td>"
                        + "<td style='white-space:nowrap'>"
                        + "<button class='btn btn-sm' data-view='" + r.id + "'>History</button> "
                        + "<button class='btn btn-sm' data-rescan='" + r.id + "'>Rescan</button> "
                        + "<button class='btn btn-sm' data-compare='" + r.id + "'>Compare</button> "
                        + (r.latest_scan_id ? "<button class='btn btn-sm' data-dl='" + r.latest_scan_id + "' data-fmt='pdf'>Report</button>" : "")
                        + "</td></tr>";
                }).join("") : emptyRow(12, "No URLs scanned yet. Submit one to begin.");
            }).catch(function (e) { toast(e.message, "error"); });
        }

        qs("#urlSearch").addEventListener("input", function (ev) { state.q = ev.target.value; load(); });
        qs("#urlRisk").addEventListener("change", function (ev) { state.risk = ev.target.value; load(); });
        qs("#urlStatus").addEventListener("change", function (ev) { state.status = ev.target.value; load(); });
        qs("#urlSort").addEventListener("change", function (ev) {
            var parts = ev.target.value.split(":");
            state.sort = parts[0]; state.order = parts[1]; load();
        });

        document.addEventListener("click", function (ev) {
            var v = ev.target.closest("[data-view]");
            var rs = ev.target.closest("[data-rescan]");
            var cp = ev.target.closest("[data-compare]");
            if (v) { openHistory(v.getAttribute("data-view")); }
            if (rs) { rescan(rs.getAttribute("data-rescan")); }
            if (cp) { compare(cp.getAttribute("data-compare")); }
        });

        function openHistory(urlId) {
            api("url-inventory/" + urlId).then(function (data) {
                var row = data.url || {};
                qs("#detailTitle").textContent = row.normalized_url || ("URL #" + urlId);
                var hist = data.scan_history || [];
                qs("#historyBody").innerHTML = hist.length ? hist.map(function (s) {
                    return "<tr><td class='mono'><a href='/security/scans/" + s.id + "'>#" + s.id + "</a></td>"
                        + "<td>" + statusBadge(s.scan_status) + "</td>"
                        + "<td class='mono'>" + esc(s.scan_type) + "</td>"
                        + "<td class='mono'>" + (s.total_findings || 0) + "</td>"
                        + "<td class='mono' style='color:" + riskColor(s.overall_risk_score) + "'>" + (s.overall_risk_score || 0) + "</td>"
                        + "<td>" + gradeChip(s.security_grade) + "</td>"
                        + "<td class='muted'>" + fmtDate(s.created_at) + "</td>"
                        + "<td>" + reportButtons(s.id) + "</td></tr>";
                }).join("") : emptyRow(8, "No scans for this URL.");
                qs("#detailPanel").style.display = "block";
                qs("#comparePanel").style.display = "none";
                qs("#detailPanel").scrollIntoView({ behavior: "smooth", block: "nearest" });
            }).catch(function (e) { toast(e.message, "error"); });
        }

        function rescan(urlId) {
            api("url-inventory/" + urlId + "/rescan", { method: "POST", query: { scan_type: "passive" } })
                .then(function (res) {
                    toast(res.message || "Re-scan queued.", "ok");
                    window.location.href = "/security/scans/" + res.scan_id + "/progress";
                }).catch(function (e) { toast(e.message, "error"); });
        }

        function compare(urlId) {
            api("url-inventory/" + urlId + "/compare").then(function (data) {
                var l = data.latest || {}, p = data.previous || {}, d = data.delta || {};
                qs("#comparePanel").innerHTML =
                    '<div class="card-head"><div><div class="card-title">Scan comparison</div>'
                    + '<div class="card-sub">' + esc(data.url || "") + "</div></div>"
                    + '<button class="btn btn-sm" id="compareClose">Close</button></div>'
                    + '<div class="grid-2"><div>'
                    + '<div class="kpi-label">Latest scan #' + l.id + "</div>"
                    + '<div class="mt-1">' + statusBadge(l.scan_status) + " " + gradeChip(l.security_grade) + "</div>"
                    + '<div class="mono mt-1">risk ' + (l.overall_risk_score || 0) + " · findings " + (l.total_findings || 0) + "</div>"
                    + "</div><div>"
                    + '<div class="kpi-label">Previous scan #' + p.id + "</div>"
                    + '<div class="mt-1">' + statusBadge(p.scan_status) + " " + gradeChip(p.security_grade) + "</div>"
                    + '<div class="mono mt-1">risk ' + (p.overall_risk_score || 0) + " · findings " + (p.total_findings || 0) + "</div>"
                    + "</div></div>"
                    + '<div class="stat-inline mt-2">'
                    + '<div><div class="si-label">Risk Δ</div><div class="si-val" style="color:' + ((d.risk_score || 0) > 0 ? "var(--sev-critical)" : "var(--sev-low)") + '">' + (d.risk_score > 0 ? "+" : "") + (d.risk_score || 0) + "</div></div>"
                    + '<div><div class="si-label">New findings</div><div class="si-val">' + (data.new_findings || []).length + "</div></div>"
                    + '<div><div class="si-label">Resolved</div><div class="si-val">' + (data.resolved_findings || []).length + "</div></div>"
                    + '<div><div class="si-label">Persisting</div><div class="si-val">' + (data.persisting_findings || []).length + "</div></div>"
                    + "</div>";
                qs("#comparePanel").style.display = "block";
                qs("#detailPanel").style.display = "none";
                var close = qs("#compareClose");
                if (close) { close.addEventListener("click", function () { qs("#comparePanel").style.display = "none"; }); }
                qs("#comparePanel").classList.add("card");
                qs("#comparePanel").scrollIntoView({ behavior: "smooth", block: "nearest" });
            }).catch(function (e) { toast(e.message, "error"); });
        }

        load();
    }

    // ── page: scan history ──────────────────────────────────────────────────
    function historyPage() {
        var state = { status: "", scan_type: "" };
        var urlMap = {};

        api("url-inventory", { query: { limit: 500 } }).then(function (rows) {
            rows.forEach(function (r) { urlMap[r.id] = r.normalized_url; });
        }).catch(function () { });

        function load() {
            api("url-scans", { query: { status: state.status, scan_type: state.scan_type, limit: 200 } })
                .then(function (rows) {
                    qs("#historyBody").innerHTML = rows.length ? rows.map(function (s) {
                        return "<tr>"
                            + "<td class='mono'><a href='/security/scans/" + s.id + "'>#" + s.id + "</a></td>"
                            + "<td class='mono' style='max-width:240px;word-break:break-all'>" + esc(urlMap[s.url_id] || ("url #" + s.url_id)) + "</td>"
                            + "<td class='mono'>" + esc(s.scan_type) + "</td>"
                            + "<td>" + statusBadge(s.scan_status) + "</td>"
                            + "<td class='mono'>" + (s.total_findings || 0) + "</td>"
                            + "<td class='mono' style='color:var(--sev-critical)'>" + (s.critical_count || 0) + "</td>"
                            + "<td class='mono' style='color:var(--sev-high)'>" + (s.high_count || 0) + "</td>"
                            + "<td class='mono' style='color:var(--sev-medium)'>" + (s.medium_count || 0) + "</td>"
                            + "<td class='mono' style='color:" + riskColor(s.overall_risk_score) + "'>" + (s.overall_risk_score || 0) + "</td>"
                            + "<td>" + gradeChip(s.security_grade) + "</td>"
                            + "<td class='muted'>" + fmtDate(s.created_at) + "</td>"
                            + "<td class='mono'>" + (s.execution_duration != null ? s.execution_duration : "—") + "s</td>"
                            + "<td>" + reportButtons(s.id) + "</td></tr>";
                    }).join("") : emptyRow(13, "No scans recorded yet.");
                }).catch(function (e) { toast(e.message, "error"); });
        }

        qs("#hStatus").addEventListener("change", function (ev) { state.status = ev.target.value; load(); });
        qs("#hType").addEventListener("change", function (ev) { state.scan_type = ev.target.value; load(); });
        load();
    }

    // ── page: report viewer ─────────────────────────────────────────────────
    function reportPage() {
        var scanId = window.SEC_PAGE.scanId;
        if (!scanId) return;
        api("url-scans/" + scanId).then(function (data) {
            var s = data.scan || {}, url = data.url || {}, tools = data.tools || [], vulns = data.vulnerabilities || [];

            qs("#rTitle").textContent = url.normalized_url || ("Scan #" + scanId);
            qs("#rMeta").innerHTML =
                "Scan #" + s.id + " · " + esc(s.scan_type) + " · " + statusBadge(s.scan_status)
                + " · " + fmtDate(s.created_at) + " · " + (s.execution_duration != null ? s.execution_duration : "—") + "s"
                + " · authorised: " + (s.authorized ? "yes" : "no");

            qs("#rGrade").innerHTML = gradeChip(s.security_grade);
            qs("#rScore").textContent = (s.overall_risk_score != null ? s.overall_risk_score : 0);
            qs("#rScore").style.color = riskColor(s.overall_risk_score);
            qs("#rTotal").textContent = s.total_findings || 0;

            var dist = {
                Critical: s.critical_count || 0, High: s.high_count || 0, Medium: s.medium_count || 0,
                Low: s.low_count || 0, Informational: s.informational_count || 0
            };
            qs("#rDist").innerHTML = SEV_ORDER.map(function (k) {
                return '<div class="flex-between" style="padding:5px 0;border-bottom:1px solid var(--line)">'
                    + sevBadge(k) + '<span class="mono">' + (dist[k] || 0) + "</span></div>";
            }).join("");

            var srv = { id: s.id, original_url: url.original_url, normalized_url: url.normalized_url, domain: url.domain, ip_address: url.ip_address };
            qs("#rInfo").innerHTML =
                infoRow("Submitted URL", srv.original_url) + infoRow("Normalized", srv.normalized_url)
                + infoRow("Domain", srv.domain) + infoRow("IP address", srv.ip_address || "unresolved")
                + infoRow("Started", fmtDate(s.started_at)) + infoRow("Completed", fmtDate(s.completed_at));

            qs("#rToolsBody").innerHTML = tools.length ? tools.map(function (t) {
                var st = t.execution_status;
                var cls = st === "completed" ? "badge-ok" : (st === "unavailable" ? "badge-muted" : "badge-bad");
                return "<tr><td class='mono'>" + esc(t.tool_name) + "</td>"
                    + "<td class='mono'>" + esc(t.tool_version || "—") + "</td>"
                    + "<td><span class='badge " + cls + "'>" + esc(st) + "</span></td>"
                    + "<td class='mono'>" + (t.execution_time != null ? t.execution_time : "—") + "s</td>"
                    + "<td class='muted'>" + esc(t.error_message || "") + "</td></tr>";
            }).join("") : emptyRow(5, "No tool results.");

            qs("#rScope").textContent = s.scope_notes || "—";

            var box = qs("#rVulns");
            if (!vulns.length) {
                box.innerHTML = '<p class="muted">No vulnerabilities were identified by the executed engines.</p>';
            } else {
                box.innerHTML = vulns.map(function (v) {
                    var refs = (v.references || []).map(function (r) {
                        return '<li><a href="' + esc(r) + '" target="_blank" rel="noopener noreferrer">' + esc(r) + "</a></li>";
                    }).join("");
                    return '<div class="vuln-item sev-border-' + String(v.severity).toLowerCase() + '">'
                        + "<h4>" + sevBadge(v.severity) + " " + esc(v.title) + "</h4>"
                        + '<div class="muted" style="font-size:12px">' + esc(v.category) + " · confidence " + esc(v.confidence)
                        + " · discovered by " + esc(v.discovered_by)
                        + (v.cve_id ? " · CVE " + esc(v.cve_id) : "") + (v.cwe_id ? " · CWE " + esc(v.cwe_id) : "") + "</div>"
                        + "<p>" + esc(v.description) + "</p>"
                        + (v.affected_endpoint ? "<p><strong>Endpoint:</strong> <span class='mono'>" + esc(v.affected_endpoint) + "</span></p>" : "")
                        + "<p><strong>Evidence:</strong></p><pre class='code'>" + esc(JSON.stringify(v.evidence || {}, null, 2)) + "</pre>"
                        + (v.remediation ? "<p class='mt-1'><strong>Remediation:</strong> " + esc(v.remediation) + "</p>" : "")
                        + (refs ? "<p><strong>References:</strong></p><ul>" + refs + "</ul>" : "")
                        + "</div>";
                }).join("");
            }
        }).catch(function (e) { toast(e.message, "error"); });
    }

    function infoRow(k, v) {
        return '<div class="flex-between" style="padding:6px 0;border-bottom:1px solid var(--line)">'
            + '<span class="muted">' + esc(k) + '</span><span class="mono" style="text-align:right;word-break:break-all">'
            + esc(v || "—") + "</span></div>";
    }

    // ── page: vulnerability explorer ────────────────────────────────────────
    function vulnExplorerPage() {
        var state = { q: "", severity: "", category: "", tool: "" };
        function load() {
            api("vulnerability-explorer", { query: state }).then(function (data) {
                qs("#veTotal").textContent = data.total || 0;
                var items = data.items || [];
                qs("#veBody").innerHTML = items.length ? items.map(function (v) {
                    var refs = (v.references || []).map(function (r) {
                        return '<li><a href="' + esc(r) + '" target="_blank" rel="noopener noreferrer">' + esc(r) + "</a></li>";
                    }).join("");
                    return '<tr class="ve-row" data-toggle="' + v.id + '" style="cursor:pointer">'
                        + "<td>" + sevBadge(v.severity) + "</td>"
                        + "<td>" + esc(v.title) + "</td>"
                        + "<td class='muted'>" + esc(v.category) + "</td>"
                        + "<td class='mono'>" + esc(v.affected_endpoint || "—") + "</td>"
                        + "<td class='mono'>" + esc(v.discovered_by) + "</td>"
                        + "<td class='mono'><a href='/security/scans/" + v.scan_id + "'>#" + v.scan_id + "</a></td></tr>"
                        + '<tr class="ve-detail" id="ve-' + v.id + '" style="display:none"><td colspan="6">'
                        + "<p>" + esc(v.description) + "</p>"
                        + "<pre class='code'>" + esc(JSON.stringify(v.evidence || {}, null, 2)) + "</pre>"
                        + (v.remediation ? "<p class='mt-1'><strong>Remediation:</strong> " + esc(v.remediation) + "</p>" : "")
                        + (refs ? "<ul>" + refs + "</ul>" : "")
                        + "</td></tr>";
                }).join("") : emptyRow(6, "No findings match the current filters.");
            }).catch(function (e) { toast(e.message, "error"); });
        }
        document.addEventListener("click", function (ev) {
            var row = ev.target.closest(".ve-row");
            if (row) {
                var d = qs("#ve-" + row.getAttribute("data-toggle"));
                if (d) { d.style.display = d.style.display === "none" ? "table-row" : "none"; }
            }
        });
        qs("#veSearch").addEventListener("input", function (ev) { state.q = ev.target.value; load(); });
        qs("#veSeverity").addEventListener("change", function (ev) { state.severity = ev.target.value; load(); });
        qs("#veTool").addEventListener("change", function (ev) { state.tool = ev.target.value; load(); });
        load();
    }

    // ── page: tool status ───────────────────────────────────────────────────
    function toolsPage() {
        api("security-tools").then(function (data) {
            var tools = data.tools || [];
            var installed = tools.filter(function (t) { return t.installed; }).length;
            qs("#toolsInstalled").textContent = installed + " / " + tools.length;
            qs("#toolsBody").innerHTML = tools.length ? tools.map(function (t) {
                var st = t.stats || {};
                return "<tr>"
                    + "<td class='mono'>" + esc(t.tool) + "</td>"
                    + "<td class='muted'>" + esc(t.description || "") + "</td>"
                    + "<td>" + (t.active ? '<span class="badge badge-warn">active</span>' : '<span class="badge badge-ok">passive</span>') + "</td>"
                    + "<td>" + (t.requires_authorization ? '<span class="badge badge-warn">required</span>' : '<span class="badge badge-muted">n/a</span>') + "</td>"
                    + "<td>" + (t.installed ? '<span class="badge badge-ok">installed</span>' : '<span class="badge badge-muted">absent</span>') + "</td>"
                    + "<td class='mono'>" + esc(t.version || "—") + "</td>"
                    + "<td class='mono'>" + (st.completed || 0) + "</td>"
                    + "<td class='mono'>" + (st.failed || 0) + "</td>"
                    + "<td class='mono'>" + (st.unavailable || 0) + "</td>"
                    + "</tr>";
            }).join("") : emptyRow(9, "No engines registered.");
        }).catch(function (e) { toast(e.message, "error"); });
    }

    // ── page: report downloads ──────────────────────────────────────────────
    function reportsPage() {
        api("security-dashboard/overview").then(function (data) {
            var reps = data.latest_reports || [];
            qs("#rdBody").innerHTML = reps.length ? reps.map(function (r) {
                return "<tr><td class='mono'><a href='/security/scans/" + r.scan_id + "'>#" + r.scan_id + "</a></td>"
                    + "<td><span class='badge badge-muted'>" + esc(String(r.format).toUpperCase()) + "</span></td>"
                    + "<td class='mono'>" + fmtBytes(r.file_size) + "</td>"
                    + "<td class='muted'>" + fmtDate(r.generated_at) + "</td>"
                    + "<td><button class='btn btn-sm' data-dl='" + r.scan_id + "' data-fmt='" + esc(r.format) + "'>Download</button></td></tr>";
            }).join("") : emptyRow(5, "No reports generated yet.");
        }).catch(function (e) { toast(e.message, "error"); });

        var form = qs("#rdLookup");
        if (form) {
            form.addEventListener("submit", function (ev) {
                ev.preventDefault();
                var id = qs("#rdScanId").value.trim();
                if (!id) return;
                api("url-scans/" + id).then(function (data) {
                    var reports = data.reports || [];
                    qs("#rdLookupBody").innerHTML = reports.length ? reports.map(function (r) {
                        return "<tr><td class='mono'>#" + r.scan_id + "</td>"
                            + "<td><span class='badge badge-muted'>" + esc(String(r.report_format).toUpperCase()) + "</span></td>"
                            + "<td class='mono'>" + fmtBytes(r.file_size) + "</td>"
                            + "<td class='muted'>" + fmtDate(r.generated_at) + "</td>"
                            + "<td><button class='btn btn-sm' data-dl='" + r.scan_id + "' data-fmt='" + esc(r.report_format) + "'>Download</button></td></tr>";
                    }).join("") : emptyRow(5, "That scan has no stored reports.");
                }).catch(function (e) { toast(e.message, "error"); });
            });
        }
    }

    // ── page: profile ───────────────────────────────────────────────────────
    function profilePage() {
        api("security-dashboard/summary").then(function (s) {
            qs("#pfUrls").textContent = s.total_urls || 0;
            qs("#pfScans").textContent = s.total_scans || 0;
            qs("#pfScore").textContent = (s.overall_security_score != null ? s.overall_security_score : 0);
            qs("#pfGrade").textContent = s.average_grade || "—";
        }).catch(function () { });
        api("security-tools").then(function (data) {
            var tools = data.tools || [];
            qs("#pfTools").textContent = tools.filter(function (t) { return t.installed; }).length + " / " + tools.length;
        }).catch(function () { });
    }

    // ── page: admin ─────────────────────────────────────────────────────────
    function adminPage() {
        api("security-dashboard/summary").then(function (s) {
            qs("#adUsers").textContent = window.SEC_PAGE.userCount != null ? window.SEC_PAGE.userCount : "—";
            qs("#adUrls").textContent = s.total_urls || 0;
            qs("#adScans").textContent = s.total_scans || 0;
            qs("#adRunning").textContent = s.running_scans || 0;
            qs("#adFailed").textContent = s.failed_scans || 0;
        }).catch(function (e) { toast(e.message, "error"); });

        api("security-tools").then(function (data) {
            var tools = data.tools || [];
            qs("#adToolsBody").innerHTML = tools.map(function (t) {
                return "<tr><td class='mono'>" + esc(t.tool) + "</td>"
                    + "<td>" + (t.active ? "Active" : "Passive") + "</td>"
                    + "<td>" + (t.installed ? '<span class="badge badge-ok">installed</span>' : '<span class="badge badge-muted">not installed</span>') + "</td>"
                    + "<td class='mono'>" + esc(t.version || "—") + "</td></tr>";
            }).join("");
        }).catch(function () { });
    }

    // ── bootstrap ───────────────────────────────────────────────────────────
    var PAGES = {
        dashboard: dashboardPage,
        new_scan: newScanPage,
        progress: progressPage,
        urls: urlsPage,
        history: historyPage,
        report: reportPage,
        vulnerabilities: vulnExplorerPage,
        tools: toolsPage,
        reports: reportsPage,
        profile: profilePage,
        admin: adminPage
    };

    document.addEventListener("DOMContentLoaded", function () {
        var page = document.body.getAttribute("data-page");
        if (PAGES[page]) {
            try { PAGES[page](); } catch (e) { toast("Page init error: " + e.message, "error"); }
        }
    });

    window.VSTD_SEC = { api: api, toast: toast, esc: esc, sevBadge: sevBadge, gradeChip: gradeChip };
})();
