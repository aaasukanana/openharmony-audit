"use strict";
const $ = (id) => document.getElementById(id);
const labels = {
  pending: "未执行",
  queued: "等待检出",
  running: "执行中",
  completed: "正常完成",
  no_input: "无输入",
  degraded: "降级完成",
  failed: "执行失败",
  interrupted: "运行中断",
  unknown: "历史记录",
};
const layers = [
  "攻击面建模",
  "构建与上下文",
  "数据流分析",
  "结果判定",
  "PoC 验证",
  "漏洞接地",
  "补丁与复验",
  "报告与评估",
];
const descriptions = [
  "提取代码接口、加载规则，生成仓库靶标和攻击面覆盖信息。",
  "准备构建与源码上下文，记录实际构建档位、代码版本和构建结果。",
  "执行静态规则，输出候选发现、数据流路径和查询覆盖信息。",
  "对候选发现进行规则抑制和模型判定，保留不确定结果。",
  "生成并运行 PoC，记录稳定性、修复前后差异和验证证据。",
  "关联安全公告、历史修复、CVE / CWE 和受影响版本。",
  "生成最小补丁，编译、重跑 PoC，并记录每次修复尝试。",
  "汇总证据、性能和覆盖缺口，生成最终报告与 SARIF。",
];
const metricNames = {
  in: "输入",
  out: "输出",
  findings: "下游候选",
  findings_total: "L2 全部候选",
  triage_selected: "本轮 L3 判定",
  repos: "仓库",
  keep: "保留",
  drop: "抑制",
  uncertain: "不确定",
  verified: "已验证",
  crash_observed: "源码崩溃候选",
  crash_patch_candidates: "崩溃补丁候选",
  give_up: "未完成",
  samples: "样本",
  survived: "保留结果",
  attempts: "尝试",
  groundings: "接地结果",
  grounded_cves: "关联 CVE",
  positive: "正样本",
  negative: "负样本",
  interfaces: "接口",
  report_findings: "报告发现",
  coverage_gaps: "覆盖缺口",
  incomplete_path: "不完整路径",
  candidates: "候选",
};
const pocStateNames = { verified: "已验证", crash_observed: "目标源码崩溃（待核查入口）", unverified: "未验证", flaky: "不稳定", give_up: "未完成" };
const patchStateNames = { verified: "已验证", unverified: "候选补丁", give_up: "未完成" };
const artifactNames = {
  interfaces: "接口清单",
  targets: "审计靶标",
  rules: "规则集",
  coverage_matrix: "覆盖矩阵",
  coverage_gaps: "覆盖缺口",
  parser_backend: "解析器状态",
  build_results: "构建结果",
  build_log: "构建日志",
  coarse_seeds: "扫描种子",
  findings_raw: "下游候选",
  triage_selection: "本轮 L3 判定名单",
  findings_all: "全量静态候选",
  findings: "候选发现",
  verdicts: "判定结果",
  poc_results: "PoC 验证结果",
  attempts: "验证尝试",
  groundings: "漏洞接地结果",
  grounding_report: "接地报告",
  patch_results: "补丁验证",
  report: "审计报告",
  sarif: "SARIF 报告",
};
const state = {
  tasks: [],
  task: null,
  taskId: null,
  stage: "L0",
  tab: "process",
  stagePicked: false,
  error: false,
  signature: "",
  findingPage: 1,
  findingStatus: "all",
  findingQuery: "",
  findingRequest: 0,
  findingSourceSignature: "",
};
const escapeHTML = (value) =>
  String(value ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
const icon = (name) => `<svg aria-hidden="true"><use href="#${name}"/></svg>`;
const repoName = (source) =>
  String(source || "未命名任务")
    .replace(/\/$/, "")
    .split(/[/:\\]/)
    .pop()
    .replace(/\.git$/, "");
const number = (v) =>
  Number(v || 0).toLocaleString("zh-CN", { maximumFractionDigits: 2 });
const when = (date) =>
  date
    ? new Date(date).toLocaleString("zh-CN", {
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
      })
    : "—";
const badge = (s) =>
  `<span class="badge ${escapeHTML(s)}">${escapeHTML(labels[s] || s)}</span>`;
const empty = (message) =>
  `<div class="empty-output">${escapeHTML(message)}</div>`;
function toast(text) {
  $("toast").textContent = text;
  $("toast").style.display = "block";
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => ($("toast").style.display = "none"), 4500);
}
async function api(path, options) {
  const response = await fetch(path, options);
  const value = await response.json();
  if (!response.ok) throw new Error(value.error || "请求失败");
  return value;
}
function fileURL(ref, category = "artifacts") {
  return `/api/tasks/${encodeURIComponent(state.taskId)}/file?category=${category}&ref=${encodeURIComponent(ref)}`;
}
function blankStages() {
  return layers.map((name, i) => ({
    id: `L${i}`,
    name,
    status: "pending",
    artifacts: {},
    degradations: [],
    steps: [],
    metrics: {},
    elapsed_s: 0,
  }));
}
function stages() {
  return state.task?.stages || blankStages();
}
function renderTaskList() {
  const filter = $("task-search").value.toLowerCase();
  const items = state.tasks.filter((t) =>
    t.repository.toLowerCase().includes(filter),
  );
  $("task-count").textContent = state.tasks.length;
  $("task-list").innerHTML = items.length
    ? items
        .map(
          (t) =>
            `<button class="task-item ${t.id === state.taskId ? "selected" : ""}" data-task="${escapeHTML(t.id)}"><span class="task-name"><span class="status-dot ${escapeHTML(t.status)}"></span>${escapeHTML(repoName(t.repository))}</span><span class="task-meta"><span>${escapeHTML(labels[t.status] || t.status)}</span><span>${when(t.created_at)}</span></span></button>`,
        )
        .join("")
    : '<p class="sidebar-empty">还没有匹配的审计任务</p>';
}
async function selectTask(id) {
  state.taskId = id;
  state.stagePicked = false;
  state.signature = "";
  state.findingPage = 1;
  state.findingSourceSignature = "";
  state.findingQuery = "";
  state.findingStatus = "all";
  $("finding-search").value = "";
  $("finding-status").value = "all";
  history.replaceState(null, "", `#${encodeURIComponent(id)}`);
  await refresh();
}
function render() {
  const task = state.task;
  $("empty-hero").hidden = !!task;
  $("run-header").hidden = !task;
  $("coverage-notice").hidden = !task?.degradations;
  $("page-title").textContent = task
    ? repoName(task.repository)
    : "让每一层审计，留下证据。";
  $("page-description").textContent = task
    ? `独立源码检出 · ${task.mode === "standard" ? "标准" : "严格"}档 · ${task.engine === "langgraph" ? "LangGraph 编排" : task.engine === "sequential" ? "顺序执行" : "历史运行"} · ${when(task.created_at)}`
    : "输入一个代码仓库，沿着 L0–L7 查看分析过程与阶段产物。";
  $("stat-progress").innerHTML = task
    ? `${task.completed}<small> / 8</small>`
    : "—<small> / 8</small>";
  $("stat-status").textContent = task
    ? labels[task.status] || task.status
    : "等待任务输入";
  $("stat-findings").textContent = task
    ? task.stages[2].status === "pending"
      ? "—"
      : number(task.findings)
    : "—";
  $("stat-artifacts").textContent = task ? number(task.artifact_count) : "—";
  $("stat-warnings").textContent = task ? number(task.degradations) : "—";
  if (task) {
    $("repository-label").textContent = task.repository;
    $("commit-label").textContent = task.commit
      ? task.commit.slice(0, 12)
      : task.revision || "HEAD";
    $("run-status").className = `badge ${task.status}`;
    $("run-status").textContent = labels[task.status] || task.status;
    $("run-id-footer").textContent = task.id;
  }
  if (!state.stagePicked && task) {
    const running = task.stages.find((s) => s.status === "running");
    const last = task.stages.filter((s) => s.status !== "pending").at(-1);
    state.stage = (running || last || task.stages[0]).id;
  }
  renderStageFlow();
  renderInspector();
  renderActivity();
  renderArtifacts();
  if (state.tab === "findings") {
    const sourceSignature = JSON.stringify(stages().slice(2, 5).map((s) => s.artifacts));
    if (sourceSignature !== state.findingSourceSignature) {
      state.findingSourceSignature = sourceSignature;
      renderFindings();
    }
  }
  if (state.tab === "reports") renderReports();
  $("live-label").textContent =
    task && ["running", "queued"].includes(task.status)
      ? "实时同步中"
      : "已同步运行记录";
}
function renderStageFlow() {
  $("stage-flow").innerHTML = stages()
    .map(
      (s) =>
        `<button class="stage-node ${s.status} ${s.id === state.stage ? "selected" : ""}" data-stage="${s.id}" aria-pressed="${s.id === state.stage}"><div class="node-top"><code>${s.id}</code><span class="node-icon">${s.status === "completed" ? "✓" : s.status === "degraded" ? "!" : s.status === "failed" ? "×" : s.status === "running" ? "" : "·"}</span></div><div class="node-name">${s.name}</div><div class="node-meta">${labels[s.status]}${s.elapsed_s ? ` · ${number(s.elapsed_s)}s` : ""}</div></button>`,
    )
    .join("");
}
function renderInspector() {
  const s = stages().find((s) => s.id === state.stage) || stages()[0];
  const warningOpen = $("stage-warnings").open;
  $("detail-layer").textContent = s.id;
  $("detail-name").textContent = s.name;
  $("detail-status").className = `badge ${s.status}`;
  $("detail-status").textContent = labels[s.status];
  $("stage-description").textContent = descriptions[Number(s.id.slice(1))];
  const extras = Object.entries(s.metrics.extra || {});
  $("stage-metrics").innerHTML = extras
    .map(
      ([k, v]) =>
        `<span class="metric-chip"><span>${escapeHTML(metricNames[k] || k)}</span><strong>${number(v)}</strong></span>`,
    )
    .join("");
  $("stage-artifact-count").textContent = Object.keys(s.artifacts).length;
  $("stage-artifacts").innerHTML =
    Object.entries(s.artifacts)
      .map(
        ([k, ref]) =>
          `<button class="artifact-row" data-file="${escapeHTML(ref)}" data-title="${escapeHTML(artifactNames[k] || k)}">${icon("file")}<span class="file-label"><strong>${escapeHTML(artifactNames[k] || k)}</strong><small>${escapeHTML(ref)}</small></span><span>↗</span></button>`,
      )
      .join("") ||
    empty(
      s.status === "pending"
        ? "此阶段尚未执行，产物将在完成后显示。"
        : s.status === "running"
          ? "阶段正在执行，已完成的内部步骤可在下方查看。"
          : s.status === "no_input"
            ? "上游没有提供可处理的输入，本阶段未执行验证。"
            : "此阶段没有发布产物，请查看降级记录。",
    );
  $("warning-count").textContent = s.degradations.length;
  $("warning-list").innerHTML =
    s.degradations
      .map(
        (d) =>
          `<div class="warning-item"><strong>${escapeHTML(d.fallback)}</strong><p>${escapeHTML(d.impact)}</p><small>${escapeHTML(d.error)}</small></div>`,
      )
      .join("") || empty("该阶段没有记录降级或异常。");
  $("stage-warnings").open = warningOpen;
  $("substep-list").innerHTML =
    s.steps
      .map(
        (m) =>
          `<div class="substep-row"><code>${escapeHTML(m.stage)}</code><span>${number(m.wall_time_s)}s · ${number(m.llm_tokens)} tokens</span></div>`,
      )
      .join("") || empty("尚无内部步骤记录。");
}
function renderActivity() {
  const records = stages().filter((s) => s.status !== "pending");
  $("activity-count").textContent = `${records.length} 个阶段`;
  $("activity-feed").innerHTML =
    records
      .map(
        (s) =>
          `<div class="activity-item"><span class="activity-symbol ${s.status}">${s.status === "degraded" ? "!" : s.status === "failed" ? "×" : s.status === "running" ? "↻" : s.status === "no_input" ? "—" : "✓"}</span><div class="activity-info"><strong>${s.id} · ${s.name}</strong><p>${labels[s.status]} · ${Object.keys(s.artifacts).length} 个产物${s.degradations.length ? ` · ${s.degradations.length} 条降级` : ""}</p><time>${s.elapsed_s ? `耗时 ${number(s.elapsed_s)} 秒` : "等待阶段结束"}</time></div></div>`,
      )
      .join("") ||
    empty(
      state.task
        ? "正在准备源码，阶段开始后会出现记录。"
        : "提交仓库后，这里会记录各层的实际执行结果。",
    );
  if (state.task?.error)
    $("activity-feed").insertAdjacentHTML(
      "beforeend",
      `<div class="warning-item"><strong>运行未完成</strong><p>${escapeHTML(state.task.error)}</p></div>`,
    );
}
function renderArtifacts() {
  const filter = $("artifact-search").value.toLowerCase();
  const rows = stages()
    .flatMap((s) =>
      Object.entries(s.artifacts).map(([kind, ref]) => ({
        layer: s.id,
        kind,
        ref,
      })),
    )
    .filter((r) => (r.kind + r.ref).toLowerCase().includes(filter));
  $("artifacts-content").innerHTML = rows.length
    ? `<table class="file-table"><thead><tr><th>产物</th><th>阶段</th><th>内容引用</th><th></th></tr></thead><tbody>${rows.map((r) => `<tr><td>${icon("file")} ${escapeHTML(artifactNames[r.kind] || r.kind)}</td><td><span class="layer-chip">${r.layer}</span></td><td><code>${escapeHTML(r.ref)}</code></td><td><button data-file="${escapeHTML(r.ref)}" data-title="${escapeHTML(artifactNames[r.kind] || r.kind)}">查看 ↗</button></td></tr>`).join("")}</tbody></table>`
    : empty("没有匹配的阶段产物。");
}
async function openFile(ref, title, category = "artifacts") {
  if (!state.task) return toast("请先选择一个审计任务");
  $("file-title").textContent = title;
  $("file-reference").textContent = ref;
  $("file-kind").textContent = category === "reports" ? "REPORT" : "ARTIFACT";
  $("file-content").textContent = "正在读取…";
  $("file-download").hidden = false;
  $("file-download").href = fileURL(ref, category);
  $("file-dialog").showModal();
  try {
    const response = await fetch(fileURL(ref, category));
    let text = await response.text();
    if (!response.ok) throw new Error(JSON.parse(text).error);
    try {
      text = JSON.stringify(JSON.parse(text), null, 2);
    } catch {}
    $("file-content").textContent = text;
  } catch (error) {
    $("file-content").textContent = error.message;
  }
}
async function renderFindings() {
  const taskId = state.taskId;
  const request = ++state.findingRequest;
  if (!state.task) {
    $("findings-content").innerHTML = empty("选择审计任务后查看全部已保存的线索。");
    $("finding-summary").textContent = "";
    $("finding-pages").innerHTML = "";
    return;
  }
  $("findings-content").innerHTML = empty("正在读取线索…");
  try {
    const params = new URLSearchParams({page: state.findingPage,
      page_size: 50, status: state.findingStatus, q: state.findingQuery});
    const data = await api(`/api/tasks/${encodeURIComponent(taskId)}/findings?${params}`);
    if (taskId !== state.taskId || request !== state.findingRequest) return;
    const counts = data.counts;
    $("finding-summary").innerHTML = `<span>全部 ${number(counts.all)}</span><span>待核查 ${number(counts.review)}</span><span>候选结论 ${number(counts.candidate || 0)}</span><span>已丢弃 ${number(counts.drop)}</span><span>已验证 ${number(counts.verified)}</span>` +
      (data.inventory_complete ? "" : `<p class="finding-limit">${escapeHTML(data.note)}</p>`);
    $("findings-content").innerHTML = data.items.length ? data.items.map((item) =>
      `<article class="finding-card"><div class="finding-card-head"><strong>${escapeHTML(item.cwe || "CWE 待定")}</strong><span class="finding-state ${escapeHTML(item.status)}">${item.status === "drop" ? "已丢弃" : item.status === "verified" ? "已验证" : item.status === "candidate" ? "候选结论" : "待核查"}</span></div>` +
      `<p class="finding-location">${escapeHTML(item.repo)} · ${escapeHTML(item.file)}:${escapeHTML(item.line)}</p>` +
      `<p class="finding-reason">${escapeHTML(item.reason)}</p>` +
      (item.has_poc ? `<p class="finding-evidence">PoC：${escapeHTML(pocStateNames[item.poc_status] || item.poc_status || "已生成")} · 补丁：${escapeHTML(patchStateNames[item.patch_status] || item.patch_status || "未生成")}</p>` : "") +
      `<small>${escapeHTML(item.query_id)} · ${escapeHTML(item.id)}</small>` +
      (item.evidence ? `<details><summary>查看判定依据</summary><pre>${escapeHTML(item.evidence)}</pre></details>` : "") +
      `</article>`).join("") : empty("没有匹配的线索。" );
    const pages = Math.ceil(data.matched / data.page_size);
    $("finding-pages").innerHTML = pages > 1 ? `<button data-finding-page="${data.page - 1}" ${data.page <= 1 ? "disabled" : ""}>上一页</button><span>第 ${number(data.page)} / ${number(pages)} 页 · 匹配 ${number(data.matched)} 条</span><button data-finding-page="${data.page + 1}" ${data.page >= pages ? "disabled" : ""}>下一页</button>` : `<span>匹配 ${number(data.matched)} 条</span>`;
  } catch (error) {
    if (request === state.findingRequest) $("findings-content").innerHTML = empty(error.message);
  }
}
async function renderReports() {
  const taskId = state.taskId;
  const reports = state.task?.reports || [];
  if (!reports.length) {
    $("reports-content").innerHTML = empty(
      "L7 完成后，Markdown 与 SARIF 报告将在这里显示。",
    );
    return;
  }
  $("reports-content").innerHTML =
    `<div class="report-links">${reports.map((ref) => `<a class="secondary" href="${fileURL(ref, "reports")}" download="${escapeHTML(ref)}">${escapeHTML(ref)} ↓</a>`).join("")}</div><div id="report-body" class="report-body">正在读取报告…</div>`;
  const markdown = reports.find((r) => r.endsWith(".md"));
  if (markdown) {
    try {
      const response = await fetch(fileURL(markdown, "reports"));
      const text = await response.text();
      if (taskId === state.taskId && $("report-body"))
        $("report-body").textContent = text;
    } catch (error) {
      if ($("report-body")) $("report-body").textContent = error.message;
    }
  }
}
function switchTab(tab) {
  state.tab = tab;
  document.querySelectorAll("[data-tab]").forEach((b) => {
    b.classList.toggle("selected", b.dataset.tab === tab);
    b.setAttribute("aria-selected", String(b.dataset.tab === tab));
  });
  document
    .querySelectorAll(".tab-panel")
    .forEach((p) => (p.hidden = p.id !== `tab-${tab}`));
  if (tab === "findings") renderFindings();
  if (tab === "artifacts") renderArtifacts();
  if (tab === "reports") renderReports();
}
async function refresh() {
  try {
    state.tasks = await api("/api/tasks");
    if (!state.taskId) {
      const hash = decodeURIComponent(location.hash.slice(1));
      state.taskId = state.tasks.some((t) => t.id === hash)
        ? hash
        : state.tasks[0]?.id || null;
    }
    if (state.taskId) {
      const requestedId = state.taskId;
      const task = await api(`/api/tasks/${encodeURIComponent(requestedId)}`);
      if (requestedId !== state.taskId) return;
      const signature = JSON.stringify(task);
      state.task = task;
      if (signature !== state.signature) {
        state.signature = signature;
        render();
      }
    } else render();
    renderTaskList();
    $("connection").textContent = "服务已连接";
    state.error = false;
  } catch (error) {
    $("connection").textContent = "服务连接中断";
    if (!state.error) toast(error.message);
    state.error = true;
  }
}
document.addEventListener("click", (event) => {
  const page = event.target.closest("[data-finding-page]");
  if (page && !page.disabled) {
    state.findingPage = Number(page.dataset.findingPage);
    renderFindings();
    return;
  }
  const close = event.target.closest(".close-dialog");
  if (close) {
    close.closest("dialog").close();
    return;
  }
  const task = event.target.closest("[data-task]");
  if (task) {
    selectTask(task.dataset.task);
    return;
  }
  const stage = event.target.closest("[data-stage]");
  if (stage) {
    state.stage = stage.dataset.stage;
    state.stagePicked = true;
    renderStageFlow();
    renderInspector();
    return;
  }
  const file = event.target.closest("[data-file]");
  if (file) {
    openFile(file.dataset.file, file.dataset.title);
    return;
  }
  const tab = event.target.closest("[data-tab]");
  if (tab) {
    switchTab(tab.dataset.tab);
    return;
  }
  const nav = event.target.closest("[data-nav]");
  if (nav) {
    if (nav.dataset.nav === "environment") {
      openEnvironment();
      return;
    }
    document
      .querySelectorAll(".nav-item")
      .forEach((n) => n.classList.toggle("active", n === nav));
    switchTab(nav.dataset.nav === "tasks" ? "process" : nav.dataset.nav);
  }
});
function newTask() {
  $("form-error").textContent = "";
  $("task-dialog").showModal();
}
$("new-task").onclick = newTask;
$("first-task").onclick = newTask;
$("refresh").onclick = () => {
  state.signature = "";
  refresh();
};
$("task-search").oninput = renderTaskList;
$("artifact-search").oninput = renderArtifacts;
$("finding-status").onchange = (event) => {
  state.findingStatus = event.target.value;
  state.findingPage = 1;
  renderFindings();
};
$("finding-search").oninput = (event) => {
  state.findingQuery = event.target.value.trim();
  state.findingPage = 1;
  clearTimeout(state.findingSearchTimer);
  state.findingSearchTimer = setTimeout(renderFindings, 250);
};
$("terminal-button").onclick = () => {
  if (!state.task) return toast("请先选择一个审计任务");
  $("file-kind").textContent = "TERMINAL";
  $("file-title").textContent = "终端输出";
  $("file-reference").textContent = state.task.id;
  $("file-content").textContent =
    state.task.terminal ||
    "该历史任务没有工作台终端日志。阶段产物仍可单独查看。";
  $("file-download").hidden = true;
  $("file-dialog").showModal();
};
$("task-form").onsubmit = async (event) => {
  event.preventDefault();
  const payload = Object.fromEntries(new FormData(event.target));
  $("submit-task").disabled = true;
  $("form-error").textContent = "";
  try {
    const job = await api("/api/tasks", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    $("task-dialog").close();
    switchTab("process");
    await selectTask(job.id);
    toast("任务已创建，正在检出源码");
  } catch (error) {
    $("form-error").textContent = error.message;
  } finally {
    $("submit-task").disabled = false;
  }
};
async function openEnvironment() {
  $("environment-dialog").showModal();
  $("environment-content").innerHTML = empty("正在检查工具…");
  try {
    const environment = await api("/api/environment");
    $("environment-content").innerHTML =
      environment.tools
        .map(
          (t) =>
            `<div class="substep-row"><code>${escapeHTML(t.name)}</code>${badge(t.present ? "completed" : "pending")}</div>`,
        )
        .join("") +
      `<div class="substep-row"><span>PoC 沙箱镜像配置</span>${badge(environment.sandbox_configured ? "completed" : "pending")}</div>`;
  } catch (error) {
    $("environment-content").innerHTML = empty(error.message);
  }
}
$("theme").onclick = () => {
  const theme =
    document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = theme;
  localStorage.setItem("ohos-audit-theme", theme);
};
document.documentElement.dataset.theme =
  localStorage.getItem("ohos-audit-theme") || "light";
render();
refresh();
setInterval(refresh, 2000);
