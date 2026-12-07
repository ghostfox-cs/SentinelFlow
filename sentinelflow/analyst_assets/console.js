"use strict";

const get = (id) => document.getElementById(id);
const api = "/api/v1/cases";
const intakeApi = "/api/v1/intake";
const pageSize = 20;
const ids = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const refs = /^(?:[0-9a-f-]+:[1-9][0-9]*|scenario:sha256:[0-9a-f]{64})$/;
const SVG_NS = "http://www.w3.org/2000/svg";
const query = () => new URLSearchParams(location.search);
const gapLabels = {
  smtp_acceptance_unobserved: "缺少邮件服务器接收记录（SMTP）",
  independent_corroboration_unobserved: "缺少独立来源佐证",
  scoped_investigation_chain_unverified: "邮件、身份与终端事件的关联待核实",
  scenario_assignment_unresolved: "收件人与终端的关联待核实",
  scenario_link_access_unobserved: "未观察到邮件链接访问",
  process_creation_unobserved: "未观察到进程创建记录",
  network_connection_unobserved: "未观察到网络连接记录",
  source_evidence_unavailable: "缺少原始证据",
  unverified_source_evidence: "原始证据待核验",
};
const recommendationLabels = {
  "collect SMTP acceptance for the scoped message and recipient": "查找该邮件和收件人的邮件服务器接收记录",
  "collect an additional telemetry source tied to the same scoped activity": "补充同一活动的独立日志来源",
};

let token = "";
let snapshot = "";
let runId = "";
let view = 0;
let list = 0;
let evidence = 0;
let listOffset = null;
let timelineOffset = 0;
let timelineRequest = 0;
let loadedCases = [];
let activeTab = "swimlane";
let currentGraphModel = null;
let currentPackageData = null;
let selectedNodeId = "";
let replayStep = 1;
let replayTimer = null;
let toastTimer = null;

function element(tag, text = "", className = "") {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
}

function svgEl(tag, attrs = {}) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
  return node;
}

function showToast(msg) {
  const t = get("toast");
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, 2200);
}

function notice(text = "") {
  get("notice").textContent = text;
  get("notice").hidden = !text;
}

async function request(path, payload) {
  const headers = token ? { Authorization: `Bearer ${token}` } : {};
  if (payload) headers["Content-Type"] = "application/json";
  const response = await fetch(path, {
    headers,
    method: payload ? "POST" : "GET",
    body: payload ? JSON.stringify(payload) : undefined,
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
  });
  if (!response.ok) {
    const messages = {
      401: "请输入有效的访问令牌。",
      403: "当前账户没有访问权限。",
      404: "该快照或调查记录不可用。",
      409: "证据或报告未通过完整性校验。",
      422: "请检查案件名称和数据来源。",
      429: "请求过于频繁，请稍后重试。",
      503: "服务暂时不可用，请稍后重试。",
    };
    const body = await response.json().catch(() => ({}));
    const detail = {
      "Investigation run changed": "调查记录已更新，请刷新案件后再查看报告。",
      exercise_not_ready: "所选演练尚未完成回放。请重新选择数据来源。",
      exercise_evidence_incomplete: "演练数据未通过核验，请选择其他来源或生成新的演练数据。",
      submission_conflict: "提交编号已被使用，请重新打开案件表单。",
      intake_read_only: "当前工作台为只读模式。",
    }[body.detail];
    const error = new Error(detail || messages[response.status] || `请求失败（HTTP ${response.status}）。`);
    error.status = response.status;
    throw error;
  }
  return response.json();
}

function showError(error) {
  if (error.status === 401) {
    token = "";
    ++view;
    ++list;
    snapshot = "";
    loadedCases = [];
    stopReplay();
    get("cases").replaceChildren();
    get("case-count").textContent = "0";
    get("case-view").hidden = true;
    get("evidence-inspector").hidden = true;
    get("empty").hidden = false;
    get("more-cases").hidden = true;
    get("authentication").hidden = false;
  }
  notice(error.message);
}

function addFact(dl, label, value, passState = null) {
  const item = element("div", "", "fact-item");
  const dd = element("dd", value);
  if (passState !== null) dd.dataset.pass = String(passState);
  item.append(element("dt", label), dd);
  dl.append(item);
}

function addEvRow(dl, label, value, isMono = false) {
  const row = element("div", "", "ev-row");
  row.append(element("dt", label), element("dd", value, isMono ? "mono" : ""));
  dl.append(row);
}

function reference(ref) {
  if (!refs.test(ref)) return element("code", ref, "mono");
  const button = element("button", ref, "reference");
  button.type = "button";
  button.title = "核对字节级证据";
  button.addEventListener("click", () => loadEvidence(ref));
  return button;
}

async function downloadRawEvidence(ref) {
  try {
    const response = await fetch(`${api}/${snapshot}/evidence/${encodeURIComponent(ref)}/raw`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
    });
    if (!response.ok) {
      const error = new Error(response.status === 409 ? "证据完整性校验未通过，拒绝下载原文。" : `下载失败（HTTP ${response.status}）。`);
      error.status = response.status;
      throw error;
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `evidence-${ref.replace(/[^a-zA-Z0-9_-]/g, "_")}.bin`;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast(`已导出校验通过的原文 ${ref}`);
  } catch (error) {
    if (error.status === 401) showError(error);
    else showToast(error.message);
  }
}

async function loadEvidence(ref) {
  const currentView = view;
  const currentEvidence = ++evidence;
  const panel = get("evidence");
  get("insp-ref").textContent = ref;
  panel.textContent = "正在核验字节级证据完整性…";
  if (matchMedia("(max-width: 1180px)").matches) get("evidence-inspector").scrollIntoView({ block: "start" });
  try {
    const data = await request(`${api}/${snapshot}/evidence/${encodeURIComponent(ref)}`);
    if (currentView !== view || currentEvidence !== evidence) return;
    const status = data.integrity_status || "missing";
    const statusMap = {
      verified: { seal: "验", text: "字节级完整性通过 · 冻结摘要与目录一致" },
      failed: { seal: "失", text: "完整性校验失败 · 拒绝信任该记录" },
      missing: { seal: "缺", text: "原始证据不可用或未归档" },
    };
    const info = statusMap[status] || { seal: "缺", text: status };

    const banner = element("div", "", "ev-banner");
    banner.dataset.status = status;
    const seal = element("span", info.seal, "seal-chip");
    seal.dataset.state = status;
    banner.append(seal, element("span", info.text));

    const dl = element("dl", "", "ev-dl");
    const origin = data.catalog?.origin;
    addEvRow(dl, "引用", ref, true);
    addEvRow(dl, "类型", data.kind || "—", true);
    addEvRow(dl, "来源文件", origin?.input_name || data.input_name || "—", true);
    addEvRow(dl, "行号", origin?.line ? `L${origin.line}` : (data.line ? `L${data.line}` : "—"), true);
    if (origin?.connector || data.connector) addEvRow(dl, "连接器", origin?.connector || data.connector, true);
    const sha = data.catalog?.byte_sha256 || data.sha256 || "";
    if (sha) addEvRow(dl, "Byte SHA-256", `${sha.slice(0, 18)}…`, true);

    const actions = element("div", "", "ev-actions");
    const rawBtn = element("button", "下载原文 (raw)", "primary-btn small-btn");
    rawBtn.type = "button";
    rawBtn.disabled = status !== "verified";
    rawBtn.addEventListener("click", () => downloadRawEvidence(ref));

    const copyBtn = element("button", "复制 SHA-256", "ghost-btn small-btn");
    copyBtn.type = "button";
    copyBtn.disabled = !sha;
    copyBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(sha);
        showToast("已复制完整 Byte SHA-256");
      } catch {
        showToast(sha);
      }
    });

    actions.append(rawBtn, copyBtn);
    panel.replaceChildren(banner, dl, actions);
  } catch (error) {
    if (currentView === view && currentEvidence === evidence) {
      panel.textContent = error.message;
      if (error.status === 401) showError(error);
    }
  }
}

// --- 2D 4-Layer Swimlane Graph Builder (Bound to Real /graph + /timeline Data) ---
const SWIMLANES = [
  { key: "email", label: "L1 邮件", y: 54 },
  { key: "identity", label: "L2 身份", y: 150 },
  { key: "endpoint", label: "L3 终端", y: 246 },
  { key: "network", label: "L4 网络与传感器", y: 342 },
];

function classifyLayer(entityType, scope) {
  const t = String(entityType || "").toLowerCase();
  const src = String(scope?.source_type || "").toLowerCase();
  if (["message", "email", "url", "domain", "attachment"].includes(t)) return "email";
  if (t === "observer" && (src.includes("mail") || src === "psl")) return "email";
  if (["user", "recipient", "account", "principal"].includes(t)) return "identity";
  if (["host", "process", "file", "registry", "service", "observer"].includes(t)) return "endpoint";
  return "network";
}

function buildGraphModel(graphData, timelineItems) {
  const rawNodes = graphData?.nodes || [];
  const rawEdges = graphData?.edges || [];
  const eventRank = new Map();
  (timelineItems || []).forEach((ev, idx) => {
    if (ev.event_id && !eventRank.has(ev.event_id)) eventRank.set(ev.event_id, idx + 1);
  });

  const nodeMap = new Map();
  const stepOf = new Map();
  rawNodes.forEach((n, idx) => {
    const id = n.entity_id || n.id || `n-${idx}`;
    const layer = classifyLayer(n.entity_type || n.type, n.scope);
    const ranks = (n.event_ids || []).map((eid) => eventRank.get(eid)).filter((r) => r !== undefined);
    const baseRank = ranks.length ? Math.min(...ranks) : 1000 + idx;
    nodeMap.set(id, {
      id,
      layer,
      type: n.entity_type || n.type || "entity",
      label: n.display_name || n.native_id || id.slice(0, 14),
      sub: n.entity_type || "entity",
      baseRank,
      refs: new Set(),
      tone: ["process", "message", "alert"].includes(String(n.entity_type || "").toLowerCase()) ? "fox" : "indigo",
    });
  });

  const edges = [];
  for (const e of rawEdges) {
    if (!nodeMap.has(e.from) || !nodeMap.has(e.to)) continue;
    const eRefs = Array.isArray(e.evidence_refs) ? e.evidence_refs : [];
    eRefs.forEach((r) => {
      nodeMap.get(e.from).refs.add(r);
      nodeMap.get(e.to).refs.add(r);
    });
    edges.push({
      from: e.from,
      to: e.to,
      label: e.type || "related",
      refs: eRefs,
      derived: e.basis === "derived",
    });
  }

  // Assign chronological steps 1..K, enforcing from.step < to.step where acyclic
  const sorted = [...nodeMap.values()].sort((a, b) => a.baseRank - b.baseRank);
  sorted.forEach((n, idx) => { stepOf.set(n.id, idx + 1); });
  for (let pass = 0; pass < 3; pass++) {
    for (const e of edges) {
      if (stepOf.get(e.to) <= stepOf.get(e.from)) {
        stepOf.set(e.to, stepOf.get(e.from) + 1);
      }
    }
  }
  const uniqueSteps = [...new Set(stepOf.values())].sort((a, b) => a - b);
  const compact = new Map(uniqueSteps.map((val, i) => [val, i + 1]));
  const maxStep = Math.max(1, uniqueSteps.length);

  const layerY = Object.fromEntries(SWIMLANES.map((l) => [l.key, l.y]));
  const slotCount = new Map();
  const nodes = sorted.map((n) => {
    const step = compact.get(stepOf.get(n.id)) || 1;
    const colFrac = maxStep === 1 ? 0.5 : (step - 1) / (maxStep - 1);
    const key = `${n.layer}:${step}`;
    const offsetIdx = slotCount.get(key) || 0;
    slotCount.set(key, offsetIdx + 1);
    const x = 185 + colFrac * 635 + offsetIdx * 24;
    const y = (layerY[n.layer] || 246) + (offsetIdx % 2 === 1 ? 26 : 0);
    const refList = [...n.refs];
    return {
      ...n,
      step,
      x,
      y,
      primaryRef: refList[0] || "",
    };
  });

  const byId = new Map(nodes.map((n) => [n.id, n]));
  const validEdges = edges.filter((e) => {
    const a = byId.get(e.from);
    const b = byId.get(e.to);
    return a && b && a.step < b.step;
  });

  return { nodes, edges: validEdges, byId, maxStep };
}

function stopReplay() {
  if (replayTimer) {
    clearInterval(replayTimer);
    replayTimer = null;
  }
}

function renderSwimlane() {
  const wrap = get("swimlane-svg-wrap");
  const scrubber = get("swimlane-scrubber");
  const slider = get("seq-slider");
  const playBtn = get("btn-play-seq");
  const label = get("seq-label");

  if (!currentGraphModel || !currentGraphModel.nodes.length) {
    wrap.replaceChildren(element("p", "当前快照暂无可绘制的图谱节点。", "muted small-text"));
    scrubber.hidden = true;
    return;
  }

  const { nodes, edges, byId, maxStep } = currentGraphModel;
  scrubber.hidden = maxStep <= 1;
  slider.max = String(maxStep);
  if (document.activeElement !== slider) slider.value = replayStep.toFixed(2);
  const stepInt = Math.max(1, Math.min(maxStep, Math.ceil(replayStep)));
  label.textContent = `T${stepInt} / T${maxStep} · ${nodes.length} 节点 · ${edges.length} 边`;
  playBtn.textContent = replayTimer ? "⏸ 暂停" : "▶ 播放攻击时序";

  const svg = svgEl("svg", { viewBox: "0 0 920 404", class: "swimlane-svg", role: "img", "aria-label": "2D 四层攻击泳道图谱" });
  const defs = svgEl("defs");
  const mkArrow = (id, color) => {
    const m = svgEl("marker", { id, viewBox: "0 0 10 10", refX: "8.5", refY: "5", markerWidth: "6.5", markerHeight: "6.5", orient: "auto" });
    m.append(svgEl("path", { d: "M 0 1.2 L 9.2 5 L 0 8.8 z", fill: color }));
    return m;
  };
  defs.append(mkArrow("arr-fox", "#E05A47"), mkArrow("arr-indigo", "#6384B8"));
  svg.append(defs);

  // 4 horizontal swimlane bands
  for (const lane of SWIMLANES) {
    svg.append(svgEl("rect", { x: 8, y: lane.y - 36, width: 904, height: 74, rx: 10, fill: "var(--surface)", stroke: "var(--border)", "stroke-width": 1 }));
    svg.append(svgEl("line", { x1: 122, y1: lane.y - 36, x2: 122, y2: lane.y + 38, stroke: "var(--border)", "stroke-dasharray": "3 3" }));
    const lbl = svgEl("text", { x: 22, y: lane.y + 4, fill: "var(--muted)", "font-size": 11.5, "font-weight": 600 });
    lbl.textContent = lane.label;
    svg.append(lbl);
  }

  // Group parallel edges between the same (from, to) pair so they fan out cleanly with zero overlap!
  const pairGroups = new Map();
  for (const e of edges) {
    const k = `${e.from}->${e.to}`;
    if (!pairGroups.has(k)) pairGroups.set(k, []);
    pairGroups.get(k).push(e);
  }

  // Edges (strictly chronological from.step < to.step, progressive draw-in + continuous flow pulse!)
  let edgeIdx = 0;
  for (const e of edges) {
    const a = byId.get(e.from);
    const b = byId.get(e.to);
    const prog = Math.max(0, Math.min(1, (replayStep - a.step) / Math.max(0.25, b.step - a.step)));
    if (prog <= 0.01) continue;

    const group = pairGroups.get(`${e.from}->${e.to}`) || [e];
    const gIdx = group.indexOf(e);
    const spread = gIdx - (group.length - 1) / 2;
    const anchorOff = spread * 14;
    const bowOff = spread * 26;

    const x1 = a.x + 68;
    const y1 = a.y + anchorOff;
    const x2 = b.x - 68;
    const y2 = b.y + anchorOff;
    const cx = (x1 + x2) / 2;
    const cy1 = y1 + bowOff;
    const cy2 = y2 + bowOff;
    const color = e.derived ? "#E05A47" : "#6384B8";
    const pathD = `M ${x1} ${y1} C ${cx} ${cy1}, ${cx} ${cy2}, ${x2} ${y2}`;

    const pathAttrs = {
      d: pathD,
      fill: "none",
      stroke: color,
      "stroke-width": e.derived ? 2 : 1.55,
      "stroke-opacity": (0.35 + prog * 0.6).toFixed(2),
      "marker-end": prog > 0.88 ? `url(#${e.derived ? "arr-fox" : "arr-indigo"})` : "none",
    };
    if (e.derived && prog >= 0.98) {
      pathAttrs["stroke-dasharray"] = "6 4";
    } else {
      pathAttrs.pathLength = "100";
      pathAttrs["stroke-dasharray"] = "100";
      pathAttrs["stroke-dashoffset"] = ((1 - prog) * 100).toFixed(1);
    }
    svg.append(svgEl("path", pathAttrs));

    // Continuous glowing flow pulse particle along completed arrows
    if (prog > 0.92) {
      const pulse = svgEl("circle", { r: 2.7, fill: color, opacity: "0.92" });
      const anim = svgEl("animateMotion", {
        dur: `${(1.85 + (edgeIdx % 3) * 0.35).toFixed(2)}s`,
        repeatCount: "indefinite",
        path: pathD,
      });
      pulse.append(anim);
      svg.append(pulse);
    }

    if (prog > 0.65) {
      const midX = (x1 + x2) / 2;
      // Cubic Bezier midpoint at t=0.5: (y1 + 3*cy1 + 3*cy2 + y2) / 8
      const curveMidY = (y1 + 3 * cy1 + 3 * cy2 + y2) / 8;
      const labelY = curveMidY + (spread > 0 ? 13 : -7);
      const pillW = Math.max(46, e.label.length * 6.2 + 12);
      svg.append(svgEl("rect", {
        x: midX - pillW / 2,
        y: labelY - 10,
        width: pillW,
        height: 14,
        rx: 4,
        fill: "var(--bg)",
        "fill-opacity": "0.92",
      }));
      const txt = svgEl("text", { x: midX, y: labelY, "text-anchor": "middle", fill: "var(--muted)", "font-size": 9.5, "font-family": "var(--code)" });
      txt.textContent = e.label;
      svg.append(txt);
    }
    edgeIdx++;
  }

  // Nodes
  for (const n of nodes) {
    const vis = Math.max(0, Math.min(1, (replayStep - (n.step - 0.85)) / 0.45));
    if (vis <= 0.02) continue;
    const isSel = n.id === selectedNodeId;
    const stroke = n.tone === "fox" ? "#E05A47" : "#6384B8";
    const g = svgEl("g", {
      class: isSel ? "graph-node node-selected" : "graph-node",
      opacity: vis.toFixed(2),
      tabindex: "0",
      role: "button",
      "aria-label": `${n.label} (${n.sub})`,
    });
    g.append(svgEl("rect", {
      class: "node-rect",
      x: n.x - 68,
      y: n.y - 22,
      width: 136,
      height: 44,
      rx: 9,
      fill: "var(--surface)",
      stroke: isSel ? "#E05A47" : stroke,
      "stroke-width": isSel ? 2.2 : 1.25,
    }));

    const stepTag = svgEl("text", { x: n.x - 58, y: n.y - 6, fill: stroke, "font-size": 9.5, "font-weight": 700, "font-family": "var(--code)" });
    stepTag.textContent = `T${n.step} · ${n.sub}`;
    g.append(stepTag);

    const title = svgEl("text", { x: n.x - 58, y: n.y + 11, fill: "var(--fg)", "font-size": 11.5, "font-weight": 600 });
    title.textContent = n.label.length > 16 ? `${n.label.slice(0, 15)}…` : n.label;
    g.append(title);

    const onPick = () => {
      selectedNodeId = n.id;
      renderSwimlane();
      if (n.primaryRef && refs.test(n.primaryRef)) {
        loadEvidence(n.primaryRef);
      } else {
        get("insp-ref").textContent = n.id.slice(0, 12);
        get("evidence").textContent = `实体 ${n.label}（${n.sub}）暂无直接关联证据引用。`;
      }
    };
    g.addEventListener("click", onPick);
    g.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); onPick(); } });
    svg.append(g);
  }

  wrap.replaceChildren(svg);
}

async function loadTimeline(offset, selectedView = view) {
  const currentRequest = ++timelineRequest;
  const data = await request(`${api}/${snapshot}/timeline?limit=${pageSize}&offset=${offset}`);
  if (selectedView !== view || currentRequest !== timelineRequest) return null;
  timelineOffset = offset;
  const rows = data.items.map((item) => {
    const row = element("tr");
    row.append(
      element("td", item.occurred_at || "—", "mono"),
      element("td", item.event_type),
      element("td", item.source_type, "mono"),
    );
    const cell = element("td");
    cell.append(reference(item.evidence_ref));
    row.append(cell);
    return row;
  });
  get("timeline").replaceChildren(...rows);
  get("previous").disabled = offset === 0;
  get("next").disabled = data.next_offset === null;
  return data.items;
}

function switchTab(tab) {
  activeTab = tab;
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    const on = btn.dataset.tab === tab;
    btn.classList.toggle("is-active", on);
    btn.setAttribute("aria-selected", String(on));
  });
  get("panel-swimlane").hidden = tab !== "swimlane";
  get("panel-timeline").hidden = tab !== "timeline";
  get("panel-hypotheses").hidden = tab !== "hypotheses";
  get("panel-policy").hidden = tab !== "policy";
}

function renderPolicyAndPackage(pkg) {
  const actionsBox = get("policy-actions");
  const metaBox = get("package-meta");
  const dlBtn = get("btn-download-pkg");
  const hdrExport = get("btn-export-pkg");
  currentPackageData = pkg || null;
  dlBtn.disabled = !pkg;
  hdrExport.disabled = !pkg;

  if (!pkg) {
    actionsBox.replaceChildren(element("p", "此快照暂无 Policy 审计轨迹（需先完成冻结快照调查）。", "muted small-text policy-row"));
    metaBox.replaceChildren();
    get("policy-meta").textContent = "—";
    return;
  }

  const actions = Array.isArray(pkg.actions) ? pkg.actions : [];
  get("policy-meta").textContent = `${actions.length} actions · LOCKED ✓`;
  if (!actions.length) {
    actionsBox.replaceChildren(element("p", "本次调查未记录额外技能动作。", "muted small-text policy-row"));
  } else {
    const rows = actions.map((a, idx) => {
      const dec = String(a.guardrail_decision || "allowed").toLowerCase();
      const row = element("div", "", dec === "denied" ? "policy-row is-denied" : "policy-row");
      const left = element("div", "", "policy-left");
      left.append(
        element("span", `#${a.step_index ?? idx + 1}`, "mono muted small-text"),
        element("span", a.skill_name || "skill", "mono policy-skill"),
        element("span", a.reason ? `· ${a.reason}` : "", "muted small-text"),
      );
      const badge = element("span", dec, "policy-badge mono");
      badge.dataset.decision = dec;
      row.append(left, badge);
      return row;
    });
    actionsBox.replaceChildren(...rows);
  }

  metaBox.replaceChildren();
  addFact(metaBox, "Schema 版本", pkg.schema_version || "—");
  addFact(metaBox, "Run ID", pkg.run_id ? `${pkg.run_id.slice(0, 14)}…` : "—");
  addFact(metaBox, "Package SHA-256", pkg.package_sha256 ? `${pkg.package_sha256.slice(0, 16)}…` : "—");
  if (pkg.budget) {
    addFact(metaBox, "查询预算使用", `${pkg.budget.used ?? pkg.actions?.length ?? 0} / ${pkg.budget.limit ?? "—"}`);
  }
}

function downloadCurrentPackage() {
  if (!currentPackageData) return;
  const blob = new Blob([JSON.stringify(currentPackageData, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `sentinelflow-package-${(currentPackageData.case_id || snapshot.slice(0, 8)).replace(/[^a-zA-Z0-9_-]/g, "_")}.json`;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  showToast(`已导出可复现调查包 (${currentPackageData.package_sha256?.slice(0, 12) || "JSON"}…)`);
}

function renderCaseButtons() {
  const q = get("case-search").value.trim().toLowerCase();
  const filtered = loadedCases.filter((item) =>
    !q || (item.case_id || "").toLowerCase().includes(q) || item.snapshot_id.toLowerCase().includes(q)
  );
  get("case-count").textContent = String(filtered.length);
  const buttons = filtered.map((item) => {
    const id = item.snapshot_id;
    const button = element("button", "", "case-button");
    button.type = "button";
    button.value = id;
    button.setAttribute("aria-current", String(snapshot === id));

    const top = element("div", "", "case-btn-top");
    top.append(
      element("span", item.case_id || "案件快照", "case-btn-title"),
      element("span", item.snapshot_status === "frozen" ? "冻结" : "部分", "mono small-text muted"),
    );
    const meta = element("div", `${id.slice(0, 8)} · ${item.created_at.slice(0, 10)} · ${item.gap_count} 项缺口`, "case-btn-meta mono");
    button.append(top, meta);
    button.addEventListener("click", () => openCase(id, true));
    return button;
  });
  get("cases").replaceChildren(...(buttons.length ? buttons : [
    element("p", q ? "没有符合条件的案件。" : "暂无案件。", "muted small-text"),
  ]));
}

async function openCase(id, focus = false) {
  if (!ids.test(id)) return;
  const currentView = ++view;
  snapshot = id;
  runId = "";
  timelineOffset = 0;
  selectedNodeId = "";
  stopReplay();
  notice("正在打开案件…");
  renderCaseButtons();

  get("case-view").hidden = true;
  get("evidence-inspector").hidden = true;
  get("empty").hidden = true;
  get("insp-ref").textContent = "—";
  get("evidence").textContent = "选择泳道节点、时间线事件或主张引用以核对原始证据。";
  get("report-text").textContent = "";
  get("report-content").hidden = true;
  get("verify-report").disabled = true;
  get("view-report").disabled = true;
  renderPolicyAndPackage(null);
  switchTab("swimlane");

  try {
    const [data, graphData, tlItems] = await Promise.all([
      request(`${api}/${id}`),
      request(`${api}/${id}/graph`).catch(() => null),
      loadTimeline(0, currentView),
    ]);
    if (currentView !== view) return;

    const url = new URL(location.href);
    url.searchParams.set("snapshot", id);
    url.searchParams.delete("activity");
    history.replaceState(null, "", url);

    const title = data.case_id || "案件快照";
    get("case-title").textContent = title;
    get("hdr-case").textContent = title;
    get("snapshot-label").textContent = `snapshot: ${id}`;
    get("snapshot-meta").textContent = data.snapshot_sha256 ? `sha256:${data.snapshot_sha256.slice(0, 14)}…` : "";

    const verdict = get("verdict");
    const seal = get("verdict-seal");
    verdict.textContent = "未调查";
    delete verdict.dataset.state;
    seal.textContent = "未";
    seal.dataset.state = "unknown";

    const facts = get("facts");
    facts.replaceChildren();
    addFact(facts, "快照状态", data.snapshot_status === "frozen" ? "已冻结" : data.snapshot_status, data.snapshot_status === "frozen");
    get("gaps").textContent = "";
    get("gaps").hidden = true;
    get("claims").replaceChildren(element("li", "此快照暂无调查主张。"));
    get("hypotheses").replaceChildren(element("p", "此快照暂无竞争假设记录。", "muted small-text"));
    get("hyp-count").textContent = "";

    currentGraphModel = buildGraphModel(graphData, tlItems || []);
    replayStep = currentGraphModel.maxStep;
    renderSwimlane();
    get("tab-meta").textContent = `${currentGraphModel.nodes.length} 个节点 · ${currentGraphModel.edges.length} 条连接`;
    get("case-view").hidden = false;
    get("evidence-inspector").hidden = false;
    notice();
    if (focus) {
      get("case-title").focus({ preventScroll: true });
      get("case-title").scrollIntoView({ block: "nearest" });
    }

    if (data.snapshot_status !== "frozen") return;
    const analysis = await request(`${api}/${id}/analysis`).catch((error) => {
      if (error.status !== 404) throw error;
      return null;
    });
    if (currentView !== view || !analysis) return;

    runId = analysis.run_id;
    const decision = analysis.sufficiency;
    verdict.dataset.state = decision.verdict;
    verdict.textContent = ({
      supported: "证据支持",
      needs_verification: "待核实",
      not_supported_by_current_evidence: "现有证据不支持",
    })[decision.verdict] || decision.verdict;

    seal.dataset.state = decision.verdict;
    seal.textContent = ({
      supported: "证",
      needs_verification: "待",
      not_supported_by_current_evidence: "否",
    })[decision.verdict] || "未";

    for (const [key, label] of Object.entries({
      key_facts_grounded: "关键事实",
      source_coverage_complete: "来源覆盖",
      independent_corroboration: "独立佐证",
      no_unresolved_conflicts: "无未解决冲突",
    })) {
      const ok = Boolean(decision.checklist[key]);
      addFact(facts, label, ok ? "通过 ✓" : "待核实", ok);
    }

    const gapText = (decision.blocking_gaps || []).map((code) => gapLabels[code] || code).join(" · ");
    const recText = (decision.recommended_evidence || []).map((text) => recommendationLabels[text] || text).join("；");
    const gapSummary = gapText
      ? `阻断结案缺口：${gapText}${recText ? ` ｜ 建议补充：${recText}` : ""}`
      : "";
    get("gaps").textContent = gapSummary;
    get("gaps").hidden = !gapSummary;

    const labels = {
      endpoint_compromise: "端点失陷",
      account_compromise: "账户失陷",
      benign_routine: "正常活动",
      false_correlation: "错误关联",
      insufficient_visibility: "可见性不足",
    };
    const types = { supporting: "支持", refuting: "反驳", contextual: "上下文", gap_note: "证据缺口" };
    const categories = new Map(analysis.hypotheses.map((h) => [h.hypothesis_id, h.kind]));

    const claimNodes = analysis.claims.map((claim) => {
      const item = element("li");
      const citations = element("div", "", "claim-refs");
      citations.append(...claim.evidence_refs.map(reference));
      const kind = categories.get(claim.hypothesis_id);
      item.append(
        element("span", `${labels[kind] || kind} · ${types[claim.claim_type] || claim.claim_type}`, "claim-type"),
        element("span", claim.statement),
        citations,
      );
      return item;
    });
    if (claimNodes.length) get("claims").replaceChildren(...claimNodes);

    const hypNodes = analysis.hypotheses.map((h) => {
      const box = element("div", "", "hyp-item");
      const top = element("div", "", "hyp-top");
      const st = element("span", h.status || "open", "hyp-status");
      st.dataset.status = h.status || "open";
      top.append(element("span", `${labels[h.kind] || h.kind} (${h.kind})`, "hyp-name"), st);
      box.append(top);
      if (h.summary) box.append(element("p", h.summary, "muted small-text"));
      return box;
    });
    get("hyp-count").textContent = `${analysis.hypotheses.length} hypotheses`;
    if (hypNodes.length) get("hypotheses").replaceChildren(...hypNodes);

    get("verify-report").disabled = false;
    get("view-report").disabled = false;

    const pkg = await request(`${api}/${id}/package`).catch(() => null);
    if (currentView !== view) return;
    renderPolicyAndPackage(pkg);
  } catch (error) {
    if (currentView === view) {
      if (get("case-view").hidden) get("empty").hidden = false;
      showError(error);
    }
  }
}

async function loadCases(offset = 0, selected = "") {
  const currentList = ++list;
  get("more-cases").disabled = true;
  try {
    const data = await request(`${api}?limit=${pageSize}&offset=${offset}`);
    if (currentList !== list) return;
    loadedCases = offset ? [...loadedCases, ...data.items] : [...data.items];
    renderCaseButtons();
    listOffset = data.next_offset;
    get("more-cases").hidden = listOffset === null;
    if (!offset && selected && ids.test(selected)) await openCase(selected);
  } catch (error) {
    if (currentList === list) showError(error);
  } finally {
    if (currentList === list) get("more-cases").disabled = false;
  }
}

// --- Theme Toggle ---
function applyTheme(theme) {
  if (theme === "light") {
    document.documentElement.dataset.theme = "light";
    get("btn-theme").textContent = "深色";
  } else {
    delete document.documentElement.dataset.theme;
    get("btn-theme").textContent = "浅色";
  }
  try { localStorage.setItem("sf_ghostfox_theme", theme); } catch {}
}

try {
  applyTheme(localStorage.getItem("sf_ghostfox_theme") === "light" ? "light" : "dark");
} catch {
  applyTheme("dark");
}

get("btn-theme").addEventListener("click", () => {
  applyTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light");
});

// --- Tabs & Swimlane Playback Controls ---
document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});

get("seq-slider").addEventListener("input", (e) => {
  stopReplay();
  replayStep = Number(e.target.value);
  renderSwimlane();
});

get("btn-play-seq").addEventListener("click", () => {
  if (!currentGraphModel) return;
  if (replayTimer) {
    stopReplay();
    renderSwimlane();
    return;
  }
  if (replayStep >= currentGraphModel.maxStep - 0.02) replayStep = 1.0;
  renderSwimlane();
  replayTimer = setInterval(() => {
    replayStep = Math.min(currentGraphModel.maxStep, replayStep + 0.035);
    if (replayStep >= currentGraphModel.maxStep) stopReplay();
    renderSwimlane();
  }, 30);
});

// --- Case Controls, Auth, Pagination & Verified Report ---
get("case-search").addEventListener("input", renderCaseButtons);
get("reload").addEventListener("click", () => { notice(); loadCases(0, snapshot); });
get("more-cases").addEventListener("click", () => { if (listOffset !== null) loadCases(listOffset); });
get("connect").addEventListener("click", () => {
  token = get("token").value.trim();
  snapshot = "";
  ++view;
  get("case-view").hidden = true;
  get("cases").replaceChildren();
  get("token").value = "";
  notice();
  loadCases(0, query().get("snapshot"));
});
get("token").addEventListener("keydown", (event) => { if (event.key === "Enter") get("connect").click(); });

function paginate(offset) {
  const selectedView = view;
  loadTimeline(offset, selectedView).catch((error) => { if (selectedView === view) showError(error); });
}
get("previous").addEventListener("click", () => paginate(Math.max(0, timelineOffset - pageSize)));
get("next").addEventListener("click", () => paginate(timelineOffset + pageSize));

get("verify-report").addEventListener("click", async () => {
  const selectedView = view;
  get("report-content").hidden = false;
  get("report-status").textContent = "正在核验冻结快照、run_id 与证据引用…";
  get("report-text").textContent = "";
  try {
    const data = await request(`${api}/${snapshot}/report?expected_run_id=${encodeURIComponent(runId)}`);
    if (selectedView !== view) return;
    get("report-status").textContent = `✓ 已核验报告、冻结快照与证据引用（package_sha256: ${data.package_sha256.slice(0, 16)}…）`;
    get("report-text").textContent = data.report_markdown;
  } catch (error) {
    if (selectedView === view) {
      get("report-status").textContent = error.message;
      if (error.status === 401) showError(error);
    }
  }
});

get("btn-download-pkg").addEventListener("click", downloadCurrentPackage);
get("btn-export-pkg").addEventListener("click", downloadCurrentPackage);

// --- Case Search Modal (⌘K / Ctrl+K — Strictly Case Search Only) ---
const cmdModal = get("cmd-modal");
const cmdInput = get("cmd-input");

function renderCmd(q = "") {
  const lower = q.trim().toLowerCase();
  const matched = loadedCases.filter((c) => {
    const cid = (c.case_id || "").toLowerCase();
    const sid = (c.snapshot_id || "").toLowerCase();
    return !lower || cid.includes(lower) || sid.includes(lower);
  });
  if (!matched.length) {
    get("cmd-results").replaceChildren(element("p", "未找到匹配的案件快照。", "muted small-text policy-row"));
    return;
  }
  const nodes = matched.map((c) => {
    const btn = element("button", "", "cmd-item");
    btn.type = "button";
    const statusLabel = c.snapshot_status === "frozen" ? "已冻结" : c.snapshot_status;
    btn.append(
      element("span", c.case_id || "未命名案件快照"),
      element("span", `${c.snapshot_id.slice(0, 8)} · ${statusLabel} · gaps:${c.gap_count}`, "mono muted small-text"),
    );
    btn.addEventListener("click", () => {
      cmdModal.hidden = true;
      openCase(c.snapshot_id);
    });
    return btn;
  });
  get("cmd-results").replaceChildren(...nodes);
}

function openCmd() {
  cmdModal.hidden = false;
  cmdInput.value = "";
  renderCmd();
  cmdInput.focus();
}

get("cmd-open").addEventListener("click", openCmd);
get("cmd-close").addEventListener("click", () => { cmdModal.hidden = true; });
cmdModal.addEventListener("click", (e) => { if (e.target === cmdModal) cmdModal.hidden = true; });
cmdInput.addEventListener("input", (e) => renderCmd(e.target.value));
document.addEventListener("keydown", (e) => {
  if (get("intake-dialog").open) return;
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); openCmd(); }
  if (e.key === "Escape" && !cmdModal.hidden) cmdModal.hidden = true;
});

// --- 3D Low-Poly Origami Sleeping-Fox Entrance Animation (Zero External Dependencies, 3.05s) ---
let introRaf = null;
const easeOutCubic = (t) => 1 - Math.pow(1 - t, 3);
const easeInOutCubic = (t) => (t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2);
const clamp01 = (t) => Math.max(0, Math.min(1, t));
const lerp = (a, b, t) => a + (b - a) * t;

function rot3(p, rx, ry, rz) {
  let [x, y, z] = p;
  if (rz) { const c = Math.cos(rz), s = Math.sin(rz); [x, y] = [x * c - y * s, x * s + y * c]; }
  if (rx) { const c = Math.cos(rx), s = Math.sin(rx); [y, z] = [y * c - z * s, y * s + z * c]; }
  if (ry) { const c = Math.cos(ry), s = Math.sin(ry); [x, z] = [x * c + z * s, -x * s + z * c]; }
  return [x, y, z];
}

function build3DFoxFaces({ bodyScale, sleepPose, gaitPhase, headRoll, headYaw, tailWag }) {
  const faces = [];
  const addTri = (a, b, c, color, edge = false) => faces.push({ pts: [a, b, c], color, edge });
  const bs = bodyScale;
  const sp = sleepPose;
  const crouchY = sp * 11 * bs;
  const bob = Math.abs(Math.sin(gaitPhase)) * -3.0 * bs * (1 - sp);

  const headOffset = [sp * 2 * bs, (-13 + sp * 17) * bs + bob * 0.6, (25 - sp * 2) * bs];
  const hVert = (v) => {
    const r = rot3(v, sp * 0.16, headYaw + sp * 0.06, headRoll + sp * -0.34);
    return [r[0] + headOffset[0], r[1] + headOffset[1], r[2] + headOffset[2]];
  };

  const noseTip = hVert([0, 7, 29]), bridge = hVert([0, -2, 19]), brow = hVert([0, -11, 12]);
  const crown = hVert([0, -15, -4]), nape = hVert([0, -6, -12]);
  const cheekL = hVert([-17, 3, 6]), cheekR = hVert([17, 3, 6]);
  const ruffL = hVert([-14, 8, 0]), ruffR = hVert([14, 8, 0]);
  const jaw = hVert([0, 13, 12]), chin = hVert([0, 10, 22]);
  const backL = hVert([-12, -1, -10]), backR = hVert([12, -1, -10]);

  const earDroop = sp * 5;
  const earLT = hVert([-15 - earDroop * 0.4, -31 + earDroop, -1 - earDroop * 0.5]);
  const earLOut = hVert([-15, -8, 2]), earLIn = hVert([-5, -13, 4]), earLBk = hVert([-11, -10, -8]);
  const earRT = hVert([15 + earDroop * 0.4, -31 + earDroop, -1 - earDroop * 0.5]);
  const earROut = hVert([15, -8, 2]), earRIn = hVert([5, -13, 4]), earRBk = hVert([11, -10, -8]);

  const eyeOpen = Math.max(0.25, 1 - sp * 0.78);
  const eyeL1 = hVert([-10, -2.5 - eyeOpen, 13.8]), eyeL2 = hVert([-5.5, -1.5, 15.6]), eyeL3 = hVert([-8.5, -1.5 + eyeOpen * 2, 14.8]);
  const eyeR1 = hVert([10, -2.5 - eyeOpen, 13.8]), eyeR2 = hVert([5.5, -1.5, 15.6]), eyeR3 = hVert([8.5, -1.5 + eyeOpen * 2, 14.8]);
  const noseT = hVert([0, 4.8, 27.8]), noseL = hVert([-2.2, 7.2, 27.3]), noseR = hVert([2.2, 7.2, 27.3]);

  const VERM = [224, 90, 71], VERM2 = [204, 74, 56], CREAM = [245, 236, 224], DARK = [24, 28, 36], EARIN = [244, 212, 198];

  addTri(brow, cheekL, bridge, VERM, true);
  addTri(brow, bridge, cheekR, VERM, true);
  addTri(bridge, cheekL, noseTip, VERM2, true);
  addTri(bridge, noseTip, cheekR, VERM2, true);
  addTri(cheekL, ruffL, chin, CREAM, true);
  addTri(cheekL, chin, noseTip, CREAM, true);
  addTri(cheekR, noseTip, chin, CREAM, true);
  addTri(cheekR, chin, ruffR, CREAM, true);
  addTri(ruffL, jaw, chin, CREAM);
  addTri(chin, jaw, ruffR, CREAM);
  addTri(crown, earLIn, brow, VERM, true);
  addTri(crown, brow, earRIn, VERM, true);
  addTri(earLIn, cheekL, brow, VERM);
  addTri(earRIn, brow, cheekR, VERM);
  addTri(crown, backL, cheekL, VERM2, true);
  addTri(crown, cheekR, backR, VERM2, true);
  addTri(crown, nape, backL, VERM2);
  addTri(crown, backR, nape, VERM2);
  addTri(backL, ruffL, cheekL, CREAM);
  addTri(cheekR, ruffR, backR, CREAM);

  addTri(earLT, earLOut, earLIn, EARIN, true);
  addTri(earLT, earLBk, earLOut, VERM2, true);
  addTri(earLT, earLIn, earLBk, VERM, true);
  addTri(earRT, earRIn, earROut, EARIN, true);
  addTri(earRT, earROut, earRBk, VERM2, true);
  addTri(earRT, earRBk, earRIn, VERM, true);

  addTri(eyeL1, eyeL3, eyeL2, DARK);
  addTri(eyeR1, eyeR2, eyeR3, DARK);
  addTri(noseT, noseL, noseTip, DARK);
  addTri(noseT, noseTip, noseR, DARK);

  if (bs > 0.02) {
    const bV = (v) => [v[0] * bs, v[1] * bs + crouchY + bob, v[2] * bs];
    const neckT = bV([0, -14 + sp * 5, 21]), chestT = bV([0, -9 + sp * 3, 14]);
    const chestL = bV([-11, 2, 16]), chestR = bV([11, 2, 16]), chestB = bV([0, 14 - sp * 3, 17]);
    const midT = bV([0, -7 + sp * 2, -3]), midL = bV([-9.5, 3, -3]), midR = bV([9.5, 3, -3]), midB = bV([0, 11 - sp * 2, -3]);
    const hipT = bV([0, -9 + sp * 3, -21]), hipL = bV([-8.5, 1, -19]), hipR = bV([8.5, 1, -19]), hipB = bV([0, 9 - sp * 2, -18]);

    addTri(neckT, chestL, chestT, VERM); addTri(neckT, chestT, chestR, VERM); addTri(chestL, chestB, chestR, CREAM);
    addTri(chestT, chestL, midL, VERM); addTri(chestT, midL, midT, VERM); addTri(chestT, midT, midR, VERM); addTri(chestT, midR, chestR, VERM);
    addTri(midT, midL, hipL, VERM2); addTri(midT, hipL, hipT, VERM2); addTri(midT, hipT, hipR, VERM2); addTri(midT, hipR, midR, VERM2);
    addTri(chestL, chestB, midB, CREAM); addTri(chestL, midB, midL, CREAM); addTri(chestR, midR, midB, CREAM); addTri(chestR, midB, chestB, CREAM);
    addTri(midL, midB, hipB, CREAM); addTri(midL, hipB, hipL, CREAM); addTri(midR, hipR, hipB, CREAM); addTri(midR, hipB, midB, CREAM);
    addTri(hipT, hipL, hipB, VERM2); addTri(hipT, hipB, hipR, VERM2);

    const addLeg = (ox, oz, swing, isFront) => {
      const hip = [ox * bs, 6 * bs + crouchY + bob, oz * bs];
      const tuck = sp * (isFront ? 1.25 : -1.25);
      const len = lerp(14, 7.5, sp) * bs;
      const kL = rot3([0, len, 0], swing * 0.85 * (1 - sp) + tuck, 0, 0);
      const knee = [hip[0] + kL[0], hip[1] + kL[1], hip[2] + kL[2]];
      const pL = rot3([0, len, 0], swing * 1.15 * (1 - sp) - 0.16 + tuck * 0.4, 0, 0);
      const paw = [knee[0] + pL[0], knee[1] + pL[1], knee[2] + pL[2]];
      const w1 = 3.4 * bs, w2 = 2.0 * bs;
      addTri([hip[0] - w1, hip[1], hip[2] + w1], [hip[0] + w1, hip[1], hip[2] + w1], knee, VERM2);
      addTri([hip[0] + w1, hip[1], hip[2] + w1], [hip[0], hip[1], hip[2] - w1], knee, VERM2);
      addTri([knee[0] - w2, knee[1], knee[2] + w2], [knee[0] + w2, knee[1], knee[2] + w2], paw, DARK);
      addTri([knee[0] + w2, knee[1], knee[2] + w2], [knee[0], knee[1], knee[2] - w2], paw, DARK);
    };
    const sA = Math.sin(gaitPhase) * 0.56, sB = Math.sin(gaitPhase + Math.PI) * 0.56;
    addLeg(-7.2, 11, sA, true); addLeg(7.2, 11, sB, true);
    addLeg(-6.2, -15, sB, false); addLeg(6.2, -15, sA, false);

    // 4-Segment articulated dynamic tail
    const tBase = bV([0, -2 + sp * 7, -19]);
    const segRadii = [5.4, 8.2, 7.6, 5.2, 0.8];
    const segLen = 14.5 * bs;
    const ringPts = [];
    let cur = [...tBase];
    for (let i = 0; i < 4; i++) {
      const waveYaw = Math.sin(tailWag - i * 0.85) * (0.28 + i * 0.14) * (1 - sp * 0.72);
      const wavePitch = Math.cos(tailWag * 0.8 - i * 0.7) * 0.12 * (1 - sp * 0.65);
      const sleepYaw = sp * (0.62 + i * 0.52);
      const sleepPitch = sp * (0.14 - i * 0.05);
      const dir = rot3([0, (-3.2 + sp * 4.5) * bs, -segLen], sleepPitch + wavePitch, sleepYaw + waveYaw, 0);
      cur = [cur[0] + dir[0], cur[1] + dir[1], cur[2] + dir[2]];
      const rad = segRadii[i + 1] * bs;
      ringPts.push([
        [cur[0] - rad, cur[1], cur[2]],
        [cur[0], cur[1] - rad, cur[2]],
        [cur[0] + rad, cur[1], cur[2]],
        [cur[0], cur[1] + rad * 0.75, cur[2]],
      ]);
    }
    const r0 = segRadii[0] * bs;
    const allRings = [[
      [tBase[0] - r0, tBase[1], tBase[2]],
      [tBase[0], tBase[1] - r0, tBase[2]],
      [tBase[0] + r0, tBase[1], tBase[2]],
      [tBase[0], tBase[1] + r0 * 0.75, tBase[2]],
    ], ...ringPts];
    for (let sIdx = 0; sIdx < 4; sIdx++) {
      const A = allRings[sIdx], B = allRings[sIdx + 1];
      const isWhiteTip = sIdx === 3;
      const colA = isWhiteTip ? CREAM : (sIdx % 2 === 0 ? VERM : VERM2);
      const colB = isWhiteTip ? CREAM : VERM;
      for (let k = 0; k < 4; k++) {
        const kn = (k + 1) % 4;
        addTri(A[k], B[k], B[kn], colA);
        addTri(A[k], B[kn], A[kn], colB);
      }
    }
  }
  return faces;
}

function samplePolyline(pts, n) {
  const segs = [];
  let total = 0;
  for (let i = 0; i < pts.length - 1; i++) {
    const d = Math.hypot(pts[i + 1][0] - pts[i][0], pts[i + 1][1] - pts[i][1]);
    segs.push(d);
    total += d;
  }
  const out = [];
  for (let k = 0; k < n; k++) {
    const target = (k / (n - 1)) * total;
    let acc = 0, idx = 0;
    while (idx < segs.length - 1 && acc + segs[idx] < target) { acc += segs[idx]; idx++; }
    const t = segs[idx] > 0 ? (target - acc) / segs[idx] : 0;
    out.push([lerp(pts[idx][0], pts[idx + 1][0], t), lerp(pts[idx][1], pts[idx + 1][1], t)]);
  }
  return out;
}

const SHAPE_S = samplePolyline([
  [7.5, -9.5], [5.0, -12.5], [0.5, -13.5], [-4.5, -12.5], [-7.5, -9.2],
  [-7.5, -5.0], [-4.5, -1.8], [0.5, -0.2], [5.5, 1.6], [8.0, 5.0],
  [7.8, 9.5], [4.5, 12.8], [-0.5, 13.5], [-5.5, 12.4], [-8.2, 9.2],
], 48);

function makeLineShape(ang, halfLen) {
  const dx = Math.cos(ang) * halfLen, dy = Math.sin(ang) * halfLen;
  return samplePolyline([[-dx, -dy], [dx, dy]], 48);
}

const SHAPE_BOX = (() => {
  const r = 8, h = 16, pts = [];
  const arc = (cx, cy, a0, a1) => {
    for (let i = 0; i <= 6; i++) {
      const a = lerp(a0, a1, i / 6);
      pts.push([cx + Math.cos(a) * r, cy + Math.sin(a) * r]);
    }
  };
  arc(h - r, -h + r, -Math.PI / 2, 0);
  arc(h - r, h - r, 0, Math.PI / 2);
  arc(-h + r, h - r, Math.PI / 2, Math.PI);
  arc(-h + r, -h + r, Math.PI, Math.PI * 1.5);
  pts.push(pts[0]);
  return samplePolyline(pts, 48);
})();

function drawWrappedSegment(ctx, pts, startFrac, endFrac) {
  const N = pts.length - 1;
  const steps = Math.max(2, Math.round((endFrac - startFrac) * N));
  ctx.beginPath();
  for (let i = 0; i <= steps; i++) {
    const f = startFrac + ((endFrac - startFrac) * i) / steps;
    const wrapped = ((f % 1) + 1) % 1;
    const pos = wrapped * N;
    const idx = Math.floor(pos) % N;
    const frac = pos - Math.floor(pos);
    const x = lerp(pts[idx][0], pts[idx + 1][0], frac);
    const y = lerp(pts[idx][1], pts[idx + 1][1], frac);
    if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
  }
  ctx.stroke();
}

function finishIntroImmediate() {
  if (introRaf) { cancelAnimationFrame(introRaf); introRaf = null; }
  const overlay = get("intro-overlay");
  const canvas = get("intro-3d-canvas");
  const app = get("app-shell");
  const headerSlot = get("header-fox-slot");
  overlay.hidden = true;
  overlay.style.opacity = "0";
  canvas.hidden = true;
  app.classList.remove("is-hidden");
  headerSlot.style.opacity = "1";
}

function playIntroAnimation() {
  if (introRaf) { cancelAnimationFrame(introRaf); introRaf = null; }
  const overlay = get("intro-overlay");
  const canvas = get("intro-3d-canvas");
  const ctx = canvas.getContext("2d");
  const app = get("app-shell");
  const brand = get("intro-brand");
  const letterS = get("intro-letter-s");
  const restWord = get("intro-rest");
  const headerSlot = get("header-fox-slot");

  app.classList.add("is-hidden");
  headerSlot.style.opacity = "0";
  overlay.hidden = false;
  overlay.style.opacity = "1";
  canvas.hidden = false;
  brand.style.opacity = "0";
  brand.style.transform = "translateY(0px)";
  letterS.style.opacity = "1";
  letterS.style.transform = "none";
  letterS.style.color = "";
  restWord.style.opacity = "1";
  restWord.style.transform = "none";

  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const W = window.innerWidth, H = window.innerHeight;
  canvas.width = Math.floor(W * dpr);
  canvas.height = Math.floor(H * dpr);
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

  const startX = W / 2, startY = H / 2 - 24;
  const slotRect = headerSlot.getBoundingClientRect();
  const endX = slotRect.left + slotRect.width / 2;
  const endY = slotRect.top + slotRect.height / 2;
  const sr0 = letterS.getBoundingClientRect();
  const sStartX = sr0.left + sr0.width / 2;
  const sStartY = sr0.top + sr0.height / 2;
  const restStyle = getComputedStyle(restWord);
  const exactFont = `${restStyle.fontWeight} ${restStyle.fontSize} ${restStyle.fontFamily}`;

  let entryIdx = 0, bestDist = Infinity;
  for (let i = 0; i < SHAPE_BOX.length - 1; i++) {
    const d = Math.hypot((endX + SHAPE_BOX[i][0]) - sStartX, (endY + SHAPE_BOX[i][1]) - (sStartY + 3));
    if (d < bestDist) { bestDist = d; entryIdx = i; }
  }
  const entryFrac = entryIdx / (SHAPE_BOX.length - 1);
  const borderEntryX = endX + SHAPE_BOX[entryIdx][0];
  const borderEntryY = endY + SHAPE_BOX[entryIdx][1];
  const launchAngle = Math.atan2(borderEntryY - (sStartY + 3), borderEntryX - sStartX);
  const SHAPE_LINE = makeLineShape(launchAngle, 20);
  brand.style.transform = "translateY(8px)";

  const trailPts = [];
  let lastTrailT = 0;
  const t0 = performance.now();
  const lightDir = [0.35, -0.65, 0.67];
  const isLightTheme = () => document.documentElement.dataset.theme === "light";

  function draw2DFoxIcon(alpha) {
    if (alpha <= 0.01) return;
    ctx.save();
    ctx.globalAlpha = alpha;
    ctx.translate(endX - 10, endY - 10);
    const sc = 20 / 24;
    ctx.scale(sc, sc);
    ctx.strokeStyle = "#E05A47";
    ctx.lineWidth = 1.9;
    ctx.lineCap = "round";
    ctx.lineJoin = "round";
    ctx.beginPath();
    ctx.moveTo(4, 4); ctx.lineTo(8, 9); ctx.lineTo(16, 9); ctx.lineTo(20, 4);
    ctx.lineTo(18.5, 13.5); ctx.lineTo(12, 20); ctx.lineTo(5.5, 13.5); ctx.closePath();
    ctx.stroke();
    ctx.beginPath();
    ctx.moveTo(9.5, 13.5); ctx.lineTo(12, 15.5); ctx.lineTo(14.5, 13.5);
    ctx.stroke();
    ctx.restore();
  }

  function tick(now) {
    const s = (now - t0) / 1000;
    ctx.clearRect(0, 0, W, H);

    let cx = startX, cy = startY, modelScale = 1.48, opacity = 1.0;
    let fillAlpha = 1.0, wireBoost = 0.0, icon2DAlpha = 0.0;
    let worldYaw = 0.08, worldPitch = 0.14, headRoll = 0, headYaw = 0;
    let bodyScale = 1.0, sleepPose = 1.0, gaitPhase = 0, tailWag = 0;

    if (s < 0.72) {
      const pIn = easeOutCubic(clamp01(s / 0.26));
      opacity = pIn;
      modelScale = lerp(1.22, 1.48, pIn);
      worldYaw = 0.08 + Math.sin(s * 2.2) * 0.03;
      tailWag = s * 3.8;
      const bIn = easeOutCubic(clamp01((s - 0.06) / 0.22));
      brand.style.opacity = String(bIn);
      brand.style.transform = `translateY(${((1 - bIn) * 8).toFixed(1)}px)`;
    } else if (s < 0.96) {
      brand.style.opacity = "1";
      brand.style.transform = "translateY(0)";
      worldYaw = 0.08 + Math.sin(s * 2.2) * 0.03;
      tailWag = s * 3.8;
    } else if (s < 1.34) {
      const p = easeInOutCubic((s - 0.96) / 0.38);
      const ripP = easeOutCubic(clamp01((s - 0.96) / 0.24));
      if (ripP < 1) {
        ctx.save();
        ctx.beginPath();
        ctx.arc(sStartX - 2, sStartY - 8, 8 + ripP * 28, 0, Math.PI * 2);
        ctx.strokeStyle = `rgba(224, 90, 71, ${((1 - ripP) * 0.60).toFixed(2)})`;
        ctx.lineWidth = 1.5;
        ctx.stroke();
        ctx.restore();
      }
      sleepPose = 1.0 - p;
      worldYaw = lerp(0.08, -0.45, p);
      worldPitch = lerp(0.14, 0.16, p);
      headRoll = Math.sin(p * Math.PI * 2.5) * 0.24 * (1 - p * 0.4);
      modelScale = lerp(1.48, 1.36, p);
      tailWag = s * 10.5;
    } else if (s < 1.56) {
      const p = easeInOutCubic((s - 1.34) / 0.22);
      sleepPose = 0.0;
      worldYaw = lerp(-0.45, -1.78, p);
      worldPitch = lerp(0.16, 0.18, p);
      modelScale = lerp(1.36, 1.24, p);
      tailWag = s * 13.0;
      restWord.style.opacity = String(1 - p);
      restWord.style.transform = `translateX(${(10 * p).toFixed(1)}px)`;
    } else if (s < 2.04) {
      const p = easeInOutCubic((s - 1.56) / 0.48);
      sleepPose = 0.0;
      worldYaw = -1.78;
      worldPitch = 0.18;
      gaitPhase = (s - 1.56) * 26.0;
      tailWag = s * 15.0;
      cx = lerp(startX, endX, p);
      cy = lerp(startY, endY + 3, p) + Math.sin(p * Math.PI) * -28;
      modelScale = lerp(1.24, 0.68, p);
      brand.style.opacity = "0";
      if (s - lastTrailT > 0.10) {
        lastTrailT = s;
        trailPts.push({ x: cx + 8, y: cy + 10, born: s });
      }
    } else if (s < 2.38) {
      const p = easeOutCubic((s - 2.04) / 0.34);
      cx = endX;
      cy = endY + 3;
      sleepPose = 0.0;
      bodyScale = Math.max(0, 1 - p * 1.8);
      worldYaw = lerp(-1.78, 0.0, p);
      worldPitch = lerp(0.18, 0.0, p);
      headYaw = Math.sin(p * Math.PI) * 0.20;
      headRoll = Math.sin(p * Math.PI) * -0.06;
      modelScale = lerp(0.68, 0.44, p);
    } else if (s < 3.05) {
      cx = endX;
      cy = endY + 3;
      sleepPose = 0.0;
      bodyScale = 0.0;
      worldYaw = 0.0;
      worldPitch = 0.0;
      modelScale = 0.44;
      const morphP = clamp01((s - 2.38) / 0.32);
      fillAlpha = Math.max(0, 1 - morphP * 1.45);
      wireBoost = Math.sin(morphP * Math.PI);
      opacity = Math.max(0, 1 - clamp01((morphP - 0.40) / 0.60));
      const pEnd = clamp01((s - 2.52) / 0.53);
      app.classList.remove("is-hidden");
      overlay.style.opacity = String(Math.max(0, 1 - easeOutCubic(Math.min(1, pEnd * 1.4))));
      headerSlot.style.opacity = String(easeOutCubic(clamp01(pEnd / 0.45)));
      icon2DAlpha = Math.min(easeOutCubic(morphP), pEnd < 0.55 ? 1.0 : Math.max(0, 1 - (pEnd - 0.55) / 0.35));
    } else {
      finishIntroImmediate();
      return;
    }

    draw2DFoxIcon(icon2DAlpha);

    const fgRgb = isLightTheme() ? [24, 26, 31] : [241, 245, 249];
    const vermRgb = [224, 90, 71];
    const mixCol = (t, a = 1) => `rgba(${Math.round(lerp(fgRgb[0], vermRgb[0], t))},${Math.round(lerp(fgRgb[1], vermRgb[1], t))},${Math.round(lerp(fgRgb[2], vermRgb[2], t))},${a.toFixed(2)})`;

    if (s < 0.72) {
      letterS.style.opacity = "1";
      letterS.style.color = "";
      letterS.style.transform = "none";
    } else if (s < 0.96) {
      const p = easeOutCubic((s - 0.72) / 0.24);
      letterS.style.opacity = "1";
      letterS.style.color = mixCol(p, 1);
      letterS.style.transform = `translateY(${(p * 3).toFixed(1)}px) rotate(${(-20.6 * p).toFixed(1)}deg)`;
    } else if (s < 1.56) {
      letterS.style.opacity = "1";
      letterS.style.color = mixCol(1, 1);
      letterS.style.transform = "translateY(3.0px) rotate(-20.6deg)";
    } else if (s < 2.38) {
      letterS.style.opacity = "0";
      const p = easeInOutCubic((s - 1.56) / 0.82);
      const sx = lerp(sStartX, borderEntryX, p);
      const sy = lerp(sStartY + 3, borderEntryY, p);
      const textFade = Math.max(0, 1 - p / 0.16);
      const curveIn = Math.min(1, p / 0.14);
      const straighten = easeInOutCubic(clamp01((p - 0.04) / 0.44));
      const rot = lerp(-0.36, 0, straighten);
      const lenScale = lerp(1.0, 0.36, p);
      const strokeW = lerp(3.6, 1.35, p);

      if (textFade > 0.01) {
        ctx.save();
        ctx.translate(sx, sy);
        ctx.rotate(-0.36);
        ctx.scale(lenScale, lenScale);
        ctx.font = exactFont;
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillStyle = mixCol(1, textFade);
        ctx.fillText("S", 0, 0);
        ctx.restore();
      }

      ctx.save();
      ctx.translate(sx, sy);
      ctx.rotate(rot);
      ctx.scale(lenScale, lenScale);
      ctx.beginPath();
      for (let i = 0; i < 48; i++) {
        const px = lerp(SHAPE_S[i][0], SHAPE_LINE[i][0], straighten);
        const py = lerp(SHAPE_S[i][1], SHAPE_LINE[i][1], straighten);
        if (i === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
      }
      ctx.strokeStyle = `rgba(224, 90, 71, ${(curveIn * lerp(0.98, 0.86, p)).toFixed(2)})`;
      ctx.lineWidth = strokeW / lenScale;
      ctx.lineCap = "round";
      ctx.lineJoin = "round";
      ctx.stroke();
      ctx.restore();
    } else if (s < 3.05) {
      letterS.style.opacity = "0";
      const p = easeInOutCubic((s - 2.38) / 0.67);
      const laps = p * 2.0;
      const baseAlpha = Math.min(1, p * 1.6) * (1 - clamp01((p - 0.72) / 0.28));
      const tailLen = lerp(0.55, 0.22, p);

      ctx.save();
      ctx.translate(endX, endY);
      if (p > 0.22) {
        ctx.beginPath();
        SHAPE_BOX.forEach(([x, y], i) => (i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y)));
        ctx.closePath();
        ctx.fillStyle = `rgba(224, 90, 71, ${(baseAlpha * 0.12).toFixed(2)})`;
        ctx.strokeStyle = `rgba(224, 90, 71, ${(baseAlpha * 0.45).toFixed(2)})`;
        ctx.lineWidth = lerp(1.35, 1.0, p);
        ctx.fill();
        ctx.stroke();
      }
      const headPos = entryFrac + laps;
      const tailPos = Math.max(entryFrac, headPos - tailLen);
      ctx.strokeStyle = `rgba(224, 90, 71, ${((1 - clamp01((p - 0.70) / 0.30)) * 0.95).toFixed(2)})`;
      ctx.lineWidth = lerp(1.5, 1.05, p);
      ctx.lineCap = "round";
      ctx.lineJoin = "round";
      drawWrappedSegment(ctx, SHAPE_BOX, tailPos, headPos);
      ctx.restore();
    }

    for (const pt of trailPts) {
      const age = s - pt.born;
      if (age < 0.65) {
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, 3.0 * (1 - age / 0.9), 0, Math.PI * 2);
        ctx.fillStyle = `rgba(224, 90, 71, ${((1 - age / 0.65) * 0.52).toFixed(2)})`;
        ctx.fill();
      }
    }

    const faces = build3DFoxFaces({ bodyScale, sleepPose, gaitPhase, headRoll, headYaw, tailWag });
    const projected = faces.map((f) => {
      const worldPts = f.pts.map((pt) => rot3(pt, worldPitch, worldYaw, 0));
      const u = [worldPts[1][0] - worldPts[0][0], worldPts[1][1] - worldPts[0][1], worldPts[1][2] - worldPts[0][2]];
      const v = [worldPts[2][0] - worldPts[0][0], worldPts[2][1] - worldPts[0][1], worldPts[2][2] - worldPts[0][2]];
      const nx = u[1] * v[2] - u[2] * v[1], ny = u[2] * v[0] - u[0] * v[2], nz = u[0] * v[1] - u[1] * v[0];
      const nlen = Math.hypot(nx, ny, nz) || 1;
      const shade = 0.62 + Math.abs((nx * lightDir[0] + ny * lightDir[1] + nz * lightDir[2]) / nlen) * 0.42;
      const avgZ = (worldPts[0][2] + worldPts[1][2] + worldPts[2][2]) / 3;
      const screenPts = worldPts.map(([x, y, z]) => {
        const persp = 440 / (440 - z);
        return [cx + x * modelScale * persp, cy + y * modelScale * persp];
      });
      return { screenPts, avgZ, color: f.color, shade, edge: f.edge };
    });

    projected.sort((a, b) => a.avgZ - b.avgZ);
    ctx.save();
    ctx.globalAlpha = opacity;
    for (const tri of projected) {
      const [r, g, b] = tri.color.map((ch) => Math.min(255, Math.round(ch * tri.shade)));
      ctx.beginPath();
      ctx.moveTo(tri.screenPts[0][0], tri.screenPts[0][1]);
      ctx.lineTo(tri.screenPts[1][0], tri.screenPts[1][1]);
      ctx.lineTo(tri.screenPts[2][0], tri.screenPts[2][1]);
      ctx.closePath();
      if (fillAlpha > 0.02) {
        ctx.fillStyle = `rgba(${r},${g},${b},${fillAlpha.toFixed(2)})`;
        ctx.fill();
      }
      if (wireBoost > 0.05 && tri.edge) {
        ctx.strokeStyle = `rgba(224,90,71,${(0.35 + wireBoost * 0.65).toFixed(2)})`;
        ctx.lineWidth = 1.25;
        ctx.stroke();
      } else if (fillAlpha > 0.1) {
        ctx.strokeStyle = "rgba(255,255,255,0.14)";
        ctx.lineWidth = 0.7;
        ctx.stroke();
      }
    }
    ctx.restore();

    introRaf = requestAnimationFrame(tick);
  }

  introRaf = requestAnimationFrame(tick);
}

get("intro-skip").addEventListener("click", finishIntroImmediate);
get("btn-replay-intro").addEventListener("click", playIntroAnimation);

get("view-report").addEventListener("click", () => {
  switchTab("hypotheses");
  get("verify-report").click();
  get("report-content").scrollIntoView({ block: "start" });
});

const intakeDialog = get("intake-dialog");
const intakeModule = get("intake-module");
const intakeSource = get("intake-source");
let intakeModules = [];
let sourceRequest = 0;
let pendingSubmission;
let submitting = false;

function intakeStatus(message = "", error = false) {
  const status = get("intake-status");
  status.textContent = message;
  status.hidden = !message;
  status.dataset.error = String(error);
}

async function loadSources(selected = "") {
  const module = intakeModules.find(({ id }) => id === intakeModule.value);
  const current = ++sourceRequest;
  const hint = get("intake-source-hint");
  intakeSource.replaceChildren(new Option(module.new_source_label, ""));
  hint.textContent = `${module.source_hint} 正在读取已有来源…`;
  if (selected) get("submit-intake").disabled = true;
  try {
    const suffix = selected ? `?selected=${encodeURIComponent(selected)}` : "";
    const data = await request(`${intakeApi}/modules/${encodeURIComponent(module.id)}/sources${suffix}`);
    if (current !== sourceRequest) return;
    const dates = new Intl.DateTimeFormat("zh-CN", { dateStyle: "medium", timeStyle: "short" });
    for (const item of data.items) {
      intakeSource.add(new Option(
        `${item.label} · ${dates.format(new Date(item.created_at))} · ${item.id.slice(0, 8)}`, item.id,
      ));
    }
    hint.textContent = module.source_hint;
    if (selected && data.items.some((item) => item.id === selected)) intakeSource.value = selected;
    else if (selected) intakeStatus("所选演练尚未完成回放，请确认数据来源。", true);
  } catch {
    if (current === sourceRequest) hint.textContent = "暂时无法读取已有来源。仍可生成新的演练数据。";
  } finally {
    if (current === sourceRequest && !submitting) get("submit-intake").disabled = false;
  }
}

function openIntake(activity = "") {
  if (!intakeModules.length || intakeDialog.open) return;
  intakeStatus();
  intakeDialog.showModal();
  get("intake-name").focus();
  loadSources(activity);
}

async function configureIntake() {
  try {
    const config = await request(`${intakeApi}/modules`);
    intakeModules = config.modules;
    get("workspace-mode").textContent = config.mode === "controlled" ? "受控 · 只读" : "本地工作台";
    get("workspace-mode").hidden = false;
    if (!intakeModules.length) return;
    for (const id of ["open-intake", "start-intake", "lab-link"]) get(id).hidden = false;
    get("workspace-hint").textContent = "新建案件开始调查，或从案件列表查看已有结果。";
    intakeModule.replaceChildren(...intakeModules.map(({ id, label }) => new Option(label, id)));
    const activity = query().get("activity");
    if (activity && ids.test(activity) && intakeModules.some(({ id }) => id === "psl")) {
      intakeModule.value = "psl";
      openIntake(activity);
    }
  } catch {
    get("workspace-hint").textContent = "暂时无法读取案件提交设置。请刷新页面重试，或从案件列表查看已有结果。";
  }
}

get("open-intake").addEventListener("click", () => openIntake());
get("start-intake").addEventListener("click", () => openIntake());
get("close-intake").addEventListener("click", () => intakeDialog.close());
intakeDialog.addEventListener("cancel", (event) => {
  if (submitting) event.preventDefault();
});
intakeModule.addEventListener("change", () => { intakeStatus(); loadSources(); });

get("intake-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (submitting) return;
  const name = get("intake-name").value.trim();
  if (!name) {
    intakeStatus("请输入案件名称。", true);
    get("intake-name").focus();
    return;
  }
  const input = { module: intakeModule.value, case_name: name, source_id: intakeSource.value || null };
  const key = JSON.stringify(input);
  if (pendingSubmission?.key !== key) pendingSubmission = { key, id: crypto.randomUUID() };
  submitting = true;
  get("intake-fields").disabled = get("close-intake").disabled = get("submit-intake").disabled = true;
  intakeStatus("正在导入证据并生成调查结果…");
  try {
    const result = await request(`${intakeApi}/submissions`, { ...input, request_id: pendingSubmission.id });
    pendingSubmission = undefined;
    get("intake-form").reset();
    intakeDialog.close();
    get("case-search").value = "";
    showToast("案件已提交，调查结果已生成。");
    await Promise.all([loadCases(), openCase(result.snapshot_id, true)]);
  } catch (error) {
    intakeStatus(error.status ? error.message : "连接中断，表单已保留。请重试同一次提交。", true);
  } finally {
    submitting = false;
    get("intake-fields").disabled = get("close-intake").disabled = get("submit-intake").disabled = false;
  }
});

configureIntake();
loadCases(0, query().get("snapshot"));
