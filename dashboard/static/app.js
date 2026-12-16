// CodeGuard dashboard - vanilla JS (no inline scripts; CSP-friendly, XSS-safe DOM building)
"use strict";

const SEV = ["critical", "high", "medium", "low"];
const SEV_COLORS = { critical: "#ef4444", high: "#f97316", medium: "#eab308", low: "#38bdf8" };
const $ = (id) => document.getElementById(id);
const charts = {};
let currentScan = null;
let sevFilter = "all";

// ---------------------------------------------------------------- helpers
function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else node.setAttribute(k, v);
  }
  for (const c of children) if (c != null) node.append(c);
  return node;
}

async function api(path, options = {}) {
  const res = await fetch(path, options);
  if (res.status === 204) return null;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.detail || `Request failed (${res.status})`);
  return data;
}

function setStatus(msg, type = "", loading = false) {
  const s = $("status");
  s.className = `status ${type}`;
  s.textContent = "";
  if (loading) s.append(el("span", { class: "spinner" }));
  s.append(msg);
}

function scoreColor(score) {
  if (score == null) return "#8892a8";
  if (score >= 90) return "#22c55e";
  if (score >= 75) return "#84cc16";
  if (score >= 60) return "#eab308";
  if (score >= 40) return "#f97316";
  return "#ef4444";
}

const fmtDate = (iso) => new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });

// ---------------------------------------------------------------- charts
Chart.defaults.color = "#8892a8";
Chart.defaults.font.family = "Inter, system-ui, sans-serif";
Chart.defaults.borderColor = "#1f2940";

function drawChart(id, config) {
  if (charts[id]) charts[id].destroy();
  charts[id] = new Chart($(id), config);
}

function renderCharts(stats) {
  const t = stats.totals;
  drawChart("sevChart", {
    type: "doughnut",
    data: {
      labels: SEV.map((s) => s[0].toUpperCase() + s.slice(1)),
      datasets: [{ data: SEV.map((s) => t[s]), backgroundColor: SEV.map((s) => SEV_COLORS[s]), borderColor: "#0f1420", borderWidth: 3 }],
    },
    options: { maintainAspectRatio: false, cutout: "68%", plugins: { legend: { position: "right", labels: { boxWidth: 10, boxHeight: 10 } } } },
  });

  drawChart("trendChart", {
    type: "line",
    data: {
      labels: stats.trend.map((s) => `#${s.id}`),
      datasets: [{
        label: "Score", data: stats.trend.map((s) => s.score), borderColor: "#7c5cff", backgroundColor: "rgba(124,92,255,.15)",
        fill: true, tension: 0.35, pointRadius: 4, pointBackgroundColor: stats.trend.map((s) => scoreColor(s.score)),
      }],
    },
    options: {
      maintainAspectRatio: false, scales: { y: { min: 0, max: 100, ticks: { stepSize: 25 } }, x: { grid: { display: false } } },
      plugins: { legend: { display: false }, tooltip: { callbacks: { title: (i) => stats.trend[i[0].dataIndex].target } } },
    },
  });

  drawChart("ruleChart", {
    type: "bar",
    data: {
      labels: stats.top_rules.map((r) => r.title.replace("Hardcoded Secret: ", "Secret: ")),
      datasets: [{ data: stats.top_rules.map((r) => r.count), backgroundColor: "#22d3ee", borderRadius: 5, maxBarThickness: 18 }],
    },
    options: {
      indexAxis: "y", maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: { x: { ticks: { precision: 0 } }, y: { grid: { display: false }, ticks: { autoSkip: false, font: { size: 11 } } } },
    },
  });
}

// ---------------------------------------------------------------- overview
async function loadOverview() {
  const [stats, scans] = await Promise.all([api("/api/stats"), api("/api/scans")]);
  const t = stats.totals;
  $("sScans").textContent = t.scans;
  $("sCritical").textContent = t.critical;
  $("sHigh").textContent = t.high;
  $("sMedium").textContent = t.medium;
  $("sLow").textContent = t.low;
  $("sLines").textContent = Number(t.lines).toLocaleString();
  renderCharts(stats);

  const latest = scans.find((s) => s.status === "completed");
  const ring = $("scoreRing");
  if (latest) {
    ring.style.setProperty("--p", latest.score);
    ring.style.setProperty("--c", scoreColor(latest.score));
    $("latestScore").textContent = latest.score;
    $("latestGrade").textContent = `Grade ${latest.grade}`;
    $("latestTarget").textContent = latest.target;
  }

  const body = $("history");
  body.textContent = "";
  if (!scans.length) {
    body.append(el("tr", {}, el("td", { colspan: "9", class: "muted center", text: "No scans yet — start one above." })));
    return;
  }
  for (const s of scans) {
    const failed = s.status === "failed";
    const row = el("tr", { "data-id": s.id },
      el("td", { class: "muted", text: s.id }),
      el("td", { class: "target", text: s.target, title: s.target }),
      el("td", {}, el("span", { class: `pill ${failed ? "failed" : ""}`, text: failed ? "failed" : s.source })),
      el("td", {}, failed ? "–" : el("b", { text: `${s.score} (${s.grade})` })),
      el("td", { class: s.critical ? "num-crit" : "", text: failed ? "–" : s.critical }),
      el("td", { class: s.high ? "num-high" : "", text: failed ? "–" : s.high }),
      el("td", { text: failed ? "–" : s.medium }),
      el("td", { text: failed ? "–" : s.low }),
      el("td", { class: "muted", text: fmtDate(s.created_at) }),
    );
    if (failed) row.title = s.error || "Scan failed";
    else row.addEventListener("click", () => openScan(s.id));
    body.append(row);
  }
}

// ---------------------------------------------------------------- scan detail
async function openScan(id) {
  currentScan = await api(`/api/scans/${id}`);
  const s = currentScan;
  $("detail").hidden = false;
  $("dId").textContent = s.id;
  $("dSource").textContent = s.source + (s.branch ? ` @ ${s.branch}` : "");
  $("dDate").textContent = fmtDate(s.created_at);
  $("dTarget").textContent = s.target;
  $("dMeta").textContent = `${s.files_scanned} files · ${Number(s.lines_scanned).toLocaleString()} lines · ${s.duration_ms} ms · score ${s.score}/100`;
  const g = $("dGrade");
  g.textContent = s.grade;
  g.style.color = scoreColor(s.score);
  $("dHtml").href = `/api/scans/${s.id}/report.html`;
  $("dSarif").href = `/api/scans/${s.id}/report.sarif`;
  sevFilter = "all";
  document.querySelectorAll("#sevFilter .chip").forEach((c) => c.classList.toggle("active", c.dataset.sev === "all"));
  $("search").value = "";
  renderFindings();
  $("detail").scrollIntoView({ behavior: "smooth", block: "start" });
}

function renderFindings() {
  const box = $("findings");
  box.textContent = "";
  const q = $("search").value.trim().toLowerCase();
  const list = currentScan.findings.filter((f) =>
    (sevFilter === "all" || f.severity === sevFilter) &&
    (!q || `${f.file} ${f.rule_id} ${f.title} ${f.message} ${f.snippet}`.toLowerCase().includes(q)));

  if (!currentScan.findings.length) {
    box.append(el("div", { class: "empty", text: "🎉 No security issues found in this scan." }));
    return;
  }
  if (!list.length) {
    box.append(el("div", { class: "empty", text: "No findings match the current filter." }));
    return;
  }
  for (const f of list) {
    box.append(el("article", { class: `finding ${f.severity}` },
      el("div", { class: "f-top" },
        el("span", { class: `badge ${f.severity}`, text: f.severity }),
        el("span", { class: "f-title", text: f.title }),
        el("span", { class: "f-loc", text: `${f.file}:${f.line}` }),
      ),
      el("pre", { class: "f-code", text: f.snippet }),
      el("div", { class: "f-msg", text: f.message }),
      el("div", { class: "f-fix", text: `✔ Fix: ${f.fix}` }),
      el("div", { class: "f-meta", text: [f.rule_id, f.cwe, f.owasp].filter(Boolean).join(" · ") }),
    ));
  }
}

// ---------------------------------------------------------------- events
document.querySelectorAll(".tab").forEach((tab) => tab.addEventListener("click", () => {
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t === tab));
  $("githubForm").classList.toggle("hidden", tab.dataset.tab !== "github");
  $("uploadForm").classList.toggle("hidden", tab.dataset.tab !== "upload");
  setStatus("");
}));

async function runScan(form, request, label) {
  const btn = form.querySelector("button[type=submit]");
  btn.disabled = true;
  setStatus(label, "", true);
  try {
    const scan = await request();
    setStatus(`✔ Scan #${scan.id} complete — ${scan.findings.length} finding(s), score ${scan.score}/100`, "ok");
    await loadOverview();
    await openScan(scan.id);
  } catch (err) {
    setStatus(`✖ ${err.message}`, "err");
    loadOverview();
  } finally {
    btn.disabled = false;
  }
}

$("githubForm").addEventListener("submit", (e) => {
  e.preventDefault();
  const body = { repo_url: $("repoUrl").value.trim(), branch: $("branch").value.trim() || null };
  runScan(e.target, () => api("/api/scans/github", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  }), "Cloning repository and scanning…");
});

$("uploadForm").addEventListener("submit", (e) => {
  e.preventDefault();
  const file = $("zipFile").files[0];
  if (!file) return setStatus("Choose a .zip file first", "err");
  const fd = new FormData();
  fd.append("file", file);
  runScan(e.target, () => api("/api/scans/upload", { method: "POST", body: fd }), `Uploading ${file.name} and scanning…`);
});

const drop = $("dropZone");
$("zipFile").addEventListener("change", () => { $("dropText").textContent = $("zipFile").files[0]?.name || "Drop a project .zip here or click to choose"; });
["dragenter", "dragover"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, () => drop.classList.remove("over")));
drop.addEventListener("drop", (e) => {
  e.preventDefault();
  if (e.dataTransfer.files.length) {
    $("zipFile").files = e.dataTransfer.files;
    $("dropText").textContent = e.dataTransfer.files[0].name;
  }
});

$("sevFilter").addEventListener("click", (e) => {
  const chip = e.target.closest(".chip");
  if (!chip) return;
  sevFilter = chip.dataset.sev;
  document.querySelectorAll("#sevFilter .chip").forEach((c) => c.classList.toggle("active", c === chip));
  renderFindings();
});
$("search").addEventListener("input", renderFindings);

$("dDelete").addEventListener("click", async () => {
  if (!currentScan || !confirm(`Delete scan #${currentScan.id}?`)) return;
  await api(`/api/scans/${currentScan.id}`, { method: "DELETE" });
  $("detail").hidden = true;
  currentScan = null;
  loadOverview();
});

loadOverview().catch((err) => setStatus(`✖ Could not reach the API: ${err.message}`, "err"));
