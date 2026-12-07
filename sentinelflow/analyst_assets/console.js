"use strict";

const get = (id) => document.getElementById(id);
const api = "/api/v1/cases";
const intakeApi = "/api/v1/intake";
const reviewApi = "/api/v1/reviews";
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
  "verify causal linkage between temporally adjacent cross-source events": "用关联标识和独立日志验证跨来源事件的因果关系",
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
      "This finding requires verified evidence": "该核实结果需要引用已核验的证据。",
      "A scoped SMTP acceptance record is required": "需要本案邮件与收件人的真实 SMTP 接收记录。",
      "Causal review requires records from two different sources": "因果核实须引用两个不同来源的本案证据。",
      "Review evidence failed integrity verification": "引用的证据未通过完整性校验。",
      "Review decision already recorded": "该记录已经有复核决定，请刷新。",
      "A different account must review this submission": "请由其他账户进行独立复核。",
      "Review submission ID conflict": "提交编号已使用。请关闭表单后重新核实。",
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
    get("switch-account").hidden = true;
  }
  notice(error.message);
}

function addFact(dl, label, value, passState = null, target = "") {
  const item = element("div", "", "fact-item");
  const dd = element("dd", value);
  if (passState !== null) dd.dataset.pass = String(passState);
  item.append(element("dt", label), dd);
  if (target) dd.append(reviewButton("核实", () => focusReview(target)));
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
  { key: "email", label: "L1 邮件" },
  { key: "identity", label: "L2 身份" },
  { key: "endpoint", label: "L3 终端" },
  { key: "network", label: "L4 网络与传感器" },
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
      refs: new Set(n.evidence_refs || []),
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

  const sorted = [...nodeMap.values()].sort((a, b) => a.baseRank - b.baseRank || a.id.localeCompare(b.id));
  const connections = groupConnections(edges);
  const laneOrder = new Map(SWIMLANES.map((lane, index) => [lane.key, index]));
  const slotById = new Map(sorted.map((node, index) => [node.id, index + 1]));
  const intervals = connections.flatMap((connection) => {
    const from = slotById.get(connection.from);
    const to = slotById.get(connection.to);
    return to === from + 1 ? [] : [{
      connection, left: Math.min(from, to), right: Math.max(from, to),
    }];
  }).sort((a, b) => a.left - b.left || a.right - b.right);
  const channels = [];
  for (const { connection, left, right } of intervals) {
    let channel = channels.findIndex((end) => end < left);
    if (channel < 0) channel = channels.length;
    channels[channel] = right;
    connection.track = 16 + channel * 13;
  }
  const laneTop = 69 + channels.length * 13;
  const nodes = sorted.map((node, index) => ({
    ...node, step: index + 1, x: 265 + index * COLUMN_WIDTH,
    y: laneTop + laneOrder.get(node.layer) * 96, primaryRef: [...node.refs][0] || "",
  }));
  const byId = new Map(nodes.map((node) => [node.id, node]));
  const ports = new Map(nodes.map((node) => [node.id, { out: [], incoming: [] }]));
  for (const connection of connections) {
    ports.get(connection.from).out.push(connection);
    ports.get(connection.to).incoming.push(connection);
  }
  return {
    nodes, connections, byId, ports, laneTop, edgeCount: edges.length,
    maxStep: Math.max(1, nodes.length), width: Math.max(620, 220 + nodes.length * COLUMN_WIDTH),
    height: laneTop + 340,
  };
}

function stopReplay() {
  if (replayTimer) {
    clearInterval(replayTimer);
    replayTimer = null;
  }
}

const NODE_WIDTH = 168;
const NODE_HEIGHT = 52;
const COLUMN_WIDTH = 250;
let mapViewport = null;
let mapDrag = null;
let selectedConnection = "";

function groupConnections(edges) {
  const groups = new Map();
  for (const edge of edges) {
    const key = JSON.stringify([edge.from, edge.to]);
    if (!groups.has(key)) groups.set(key, { key, from: edge.from, to: edge.to, edges: [] });
    groups.get(key).edges.push(edge);
  }
  return [...groups.values()];
}

function sizeMap() {
  const rect = get("swimlane-svg-wrap").getBoundingClientRect();
  return Math.max(rect.width, 1) / Math.max(rect.height, 1);
}

function setMap(width, centerX, centerY) {
  const model = currentGraphModel;
  if (!model?.nodes.length) return;
  const maxWidth = Math.max(model.width, model.height * sizeMap());
  width = Math.max(Math.min(width, maxWidth), Math.min(maxWidth, 280));
  const height = width / sizeMap();
  const bound = (center, span, available) => (
    span >= available ? (available - span) / 2 : Math.min(available - span, Math.max(0, center - span / 2))
  );
  mapViewport = { x: bound(centerX, width, model.width), y: bound(centerY, height, model.height), width, height };
  get("graph-canvas")?.setAttribute("viewBox", Object.values(mapViewport).join(" "));
  const region = get("graph-viewport");
  if (region) {
    for (const [key, value] of Object.entries(mapViewport)) region.setAttribute(key, value);
  }
}

function fitMap() {
  if (!currentGraphModel?.nodes.length) return;
  const { width, height } = currentGraphModel;
  setMap(Math.max(width, height * sizeMap()), width / 2, height / 2);
}

function zoomMap(factor, anchor = null) {
  if (!mapViewport) return;
  const { x, y, width, height } = mapViewport;
  const point = anchor || { x: x + width / 2, y: y + height / 2 };
  const newWidth = Math.max(280, Math.min(width * factor, Math.max(currentGraphModel.width, currentGraphModel.height * sizeMap())));
  const ratio = newWidth / width;
  setMap(newWidth, point.x + (x + width / 2 - point.x) * ratio, point.y + (y + height / 2 - point.y) * ratio);
}

function mapPoint(svg, event) {
  const point = svg.createSVGPoint();
  point.x = event.clientX;
  point.y = event.clientY;
  return point.matrixTransform(svg.getScreenCTM().inverse());
}

function renderMapSelection(title, evidenceRefs) {
  const box = get("graph-selection");
  const items = [...new Set(evidenceRefs)].map(reference);
  box.replaceChildren(element("strong", title), element("span", items.length ? "相关证据" : "暂无直接证据引用", "muted"));
  box.append(...items);
  box.hidden = false;
}

function chooseMapNode(node, locate = false) {
  selectedNodeId = node.id;
  selectedConnection = "";
  get("graph-locate").value = node.id;
  if (locate) {
    stopReplay();
    replayStep = Math.max(replayStep, node.step);
    setMap(Math.min(mapViewport?.width || 780, 780), node.x, node.y);
  }
  renderMapSelection(node.label, node.refs);
  renderSwimlane();
  if (node.primaryRef && refs.test(node.primaryRef)) loadEvidence(node.primaryRef);
}

function actOnGraphItem(item, action) {
  item.dataset.graphItem = "";
  item.addEventListener("click", action);
  item.addEventListener("keydown", (event) => {
    if (!["Enter", " "].includes(event.key)) return;
    event.preventDefault();
    action();
  });
}

function renderMapOverview(model) {
  const overview = get("graph-overview");
  const map = svgEl("svg", {
    viewBox: `0 0 ${model.width} ${model.height}`, "aria-label": "图谱小地图",
  });
  for (const node of model.nodes) {
    map.append(svgEl("rect", {
      x: node.x - NODE_WIDTH / 2, y: node.y - NODE_HEIGHT / 2,
      width: NODE_WIDTH, height: NODE_HEIGHT, rx: 8, class: "map-overview-node",
    }));
  }
  map.append(svgEl("rect", { id: "graph-viewport", ...mapViewport, class: "map-viewport" }));
  map.addEventListener("click", (event) => {
    const point = mapPoint(map, event);
    setMap(mapViewport.width, point.x, point.y);
  });
  overview.replaceChildren(map);
}

function connectionPath(model, connection) {
  const a = model.byId.get(connection.from);
  const b = model.byId.get(connection.to);
  const forward = a.step <= b.step;
  const out = model.ports.get(a.id).out;
  const incoming = model.ports.get(b.id).incoming;
  const port = (list) => NODE_HEIGHT * 0.64 * ((list.indexOf(connection) + 1) / (list.length + 1) - 0.5);
  const y1 = a.y + port(out);
  const y2 = b.y + port(incoming);
  const x1 = a.x + NODE_WIDTH / 2;
  const x2 = b.x - NODE_WIDTH / 2;
  const fromTrack = x1 + 14 + 26 * ((out.indexOf(connection) + 1) / (out.length + 1));
  const toTrack = x2 - 14 - 26 * ((incoming.indexOf(connection) + 1) / (incoming.length + 1));
  if (forward && b.step === a.step + 1) {
    return `M ${x1} ${y1} H ${(fromTrack + toTrack) / 2} V ${y2} H ${x2}`;
  }
  return `M ${x1} ${y1} H ${fromTrack} V ${connection.track} H ${toTrack} V ${y2} H ${x2}`;
}

function renderSwimlane() {
  const wrap = get("swimlane-svg-wrap");
  const scrubber = get("swimlane-scrubber");
  const slider = get("seq-slider");
  const model = currentGraphModel;
  const empty = !model?.nodes.length;
  get("graph-tools").hidden = get("graph-overview").hidden = empty;
  if (empty) {
    wrap.replaceChildren(element("p", "当前快照暂无图谱节点。", "muted small-text"));
    scrubber.hidden = true;
    return;
  }

  const { nodes, connections, maxStep, width, height, laneTop } = model;
  if (!mapViewport) {
    const initialWidth = Math.min(width, Math.max(900, height * sizeMap()));
    setMap(initialWidth, initialWidth / 2, height / 2);
    get("graph-locate").replaceChildren(new Option("选择节点", ""),
      ...nodes.map((node) => new Option(`T${node.step} · ${node.label} · ${node.sub}`, node.id)));
  }
  scrubber.hidden = maxStep <= 1;
  slider.max = String(maxStep);
  if (document.activeElement !== slider) slider.value = replayStep.toFixed(2);
  get("seq-label").textContent = `T${Math.floor(replayStep)} / T${maxStep} · ${nodes.length} 节点 · ${model.edgeCount} 边`;
  get("btn-play-seq").textContent = replayTimer ? "⏸ 暂停" : "▶ 播放事件时序";

  const svg = svgEl("svg", {
    id: "graph-canvas", viewBox: Object.values(mapViewport).join(" "), class: "swimlane-svg",
    role: "group", "aria-label": "四层交互事件图谱",
  });
  const defs = svgEl("defs");
  for (const [id, color] of [["map-observed", "#6384B8"], ["map-derived", "#E05A47"], ["map-active", "#D88B44"]]) {
    const marker = svgEl("marker", { id, viewBox: "0 0 8 8", refX: 8, refY: 4, markerWidth: 7,
      markerHeight: 7, markerUnits: "userSpaceOnUse", orient: "auto" });
    marker.append(svgEl("path", { d: "M 0 0 L 8 4 L 0 8 Z", fill: color }));
    defs.append(marker);
  }
  svg.append(defs);
  for (const [index, lane] of SWIMLANES.entries()) {
    const y = laneTop + index * 96;
    svg.append(svgEl("rect", { x: 6, y: y - 42, width: width - 12, height: 84, rx: 8, class: "map-lane" }));
    const name = svgEl("text", { x: 20, y: y + 4, class: "map-lane-label" });
    name.textContent = lane.label;
    svg.append(name);
  }

  const visibleConnections = connections.filter(({ from, to }) => (
    Math.max(model.byId.get(from).step, model.byId.get(to).step) <= Math.floor(replayStep)
  ));
  for (const connection of visibleConnections) {
    const selected = selectedConnection === connection.key;
    const related = selectedNodeId === connection.from || selectedNodeId === connection.to;
    const dimmed = (selectedConnection || selectedNodeId) && !selected && !related;
    const categories = [...new Set(connection.edges.map((edge) => edge.label))];
    const color = selected || related ? "active" : connection.edges.every((edge) => edge.derived) ? "derived" : "observed";
    const label = `${model.byId.get(connection.from).label} → ${model.byId.get(connection.to).label} · ${categories.join("、")}`;
    const group = svgEl("g", {
      class: `map-link ${dimmed ? "map-link-muted" : ""}`, tabindex: 0, role: "button", "aria-label": label,
    });
    const d = connectionPath(model, connection);
    const title = svgEl("title");
    title.textContent = label;
    group.append(title, svgEl("path", { d, class: "map-link-hit" }),
      svgEl("path", { d, class: `map-line map-line-${color}`, "marker-end": `url(#map-${color})` }));
    actOnGraphItem(group, () => {
      selectedNodeId = "";
      selectedConnection = connection.key;
      get("graph-locate").value = "";
      const endpoints = `${model.byId.get(connection.from).label} → ${model.byId.get(connection.to).label}`;
      const selection = get("graph-selection");
      selection.replaceChildren(element("strong", endpoints));
      selection.hidden = false;
      const relations = element("ul", "", "graph-relations");
      for (const edge of connection.edges) {
        const item = element("li");
        item.append(element("span", `${edge.label} · ${edge.derived ? "推导" : "观测"}`),
          ...edge.refs.map(reference));
        if (!edge.refs.length) item.append(element("span", "暂无直接证据引用", "muted"));
        relations.append(item);
      }
      selection.append(relations);
      renderSwimlane();
    });
    svg.append(group);
  }

  for (const node of nodes) {
    if (node.step > Math.floor(replayStep)) continue;
    const selected = node.id === selectedNodeId;
    const group = svgEl("g", {
      class: `graph-node ${selected ? "node-selected" : ""}`, tabindex: 0, role: "button",
      "aria-label": `${node.label} (${node.sub})`,
    });
    const title = svgEl("title");
    title.textContent = node.label;
    const x = node.x - NODE_WIDTH / 2;
    const y = node.y - NODE_HEIGHT / 2;
    const tone = node.tone === "fox" ? "#E05A47" : "#6384B8";
    const meta = svgEl("text", { x: x + 12, y: y + 18, class: "map-node-meta", fill: tone });
    meta.textContent = `T${node.step} · ${node.sub}`;
    const label = svgEl("text", { x: x + 12, y: y + 38, class: "map-node-title" });
    const characters = [...node.label];
    label.textContent = characters.length > 18 ? `${characters.slice(0, 17).join("")}…` : node.label;
    group.append(title, svgEl("rect", {
      x, y, width: NODE_WIDTH, height: NODE_HEIGHT, rx: 9, class: "node-rect",
      fill: "var(--surface)", stroke: selected ? "#D88B44" : tone, "stroke-width": selected ? 2.5 : 1.4,
    }), meta, label);
    actOnGraphItem(group, () => chooseMapNode(node));
    svg.append(group);
  }
  wrap.replaceChildren(svg);
  renderMapOverview(model);
}

const graphWrap = get("swimlane-svg-wrap");
graphWrap.addEventListener("wheel", (event) => {
  const svg = get("graph-canvas");
  if (!svg) return;
  event.preventDefault();
  zoomMap(event.deltaY < 0 ? 0.87 : 1.15, mapPoint(svg, event));
}, { passive: false });
graphWrap.addEventListener("pointerdown", (event) => {
  if (!mapViewport || event.button !== 0 || event.target.closest("[data-graph-item]")) return;
  graphWrap.setPointerCapture(event.pointerId);
  mapDrag = { clientX: event.clientX, clientY: event.clientY, ...mapViewport };
  graphWrap.classList.add("is-panning");
});
graphWrap.addEventListener("pointermove", (event) => {
  if (!mapDrag) return;
  const factor = mapDrag.width / graphWrap.clientWidth;
  setMap(mapDrag.width, mapDrag.x + mapDrag.width / 2 - (event.clientX - mapDrag.clientX) * factor,
    mapDrag.y + mapDrag.height / 2 - (event.clientY - mapDrag.clientY) * factor);
});
graphWrap.addEventListener("lostpointercapture", () => {
  mapDrag = null;
  graphWrap.classList.remove("is-panning");
});
new ResizeObserver(([entry]) => {
  if (!mapViewport || !entry.contentRect.width) return;
  const { x, y, width, height } = mapViewport;
  setMap(width, x + width / 2, y + height / 2);
}).observe(graphWrap);
get("graph-zoom-in").addEventListener("click", () => zoomMap(0.72));
get("graph-zoom-out").addEventListener("click", () => zoomMap(1.38));
get("graph-fit").addEventListener("click", fitMap);
get("graph-locate").addEventListener("change", (event) => {
  const node = currentGraphModel?.byId.get(event.target.value);
  if (node) chooseMapNode(node, true);
});

async function loadTimeline(offset, selectedView = view) {
  const currentRequest = ++timelineRequest;
  const data = await request(`${api}/${snapshot}/timeline?limit=${pageSize}&offset=${offset}`);
  if (selectedView !== view || currentRequest !== timelineRequest) return null;
  timelineOffset = offset;
  for (const item of data.items) {
    if (refs.test(item.evidence_ref)) reviewEvidence.set(item.evidence_ref, `${item.event_type} · ${item.source_type} · ${item.evidence_ref}`);
  }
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
  get("panel-review").hidden = tab !== "review";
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

const checkLabels = {
  key_facts_grounded: "关键事实",
  source_coverage_complete: "来源覆盖",
  independent_corroboration: "独立佐证",
  no_unresolved_conflicts: "无未解决冲突",
};
const reviewGuidance = {
  "check:key_facts_grounded": "按时间线核对相关主张，引用支持或反驳关键事实的记录。",
  "check:source_coverage_complete": "核对调查窗口及应覆盖的日志来源，列出仍缺失的记录。",
  "check:independent_corroboration": "核对不同生产源是否独立记录了同一活动，并说明关联键。",
  "check:no_unresolved_conflicts": "对比相互冲突的原始记录，说明哪些差异已经解释、哪些仍待确认。",
  "gap:smtp_acceptance_unobserved": "按 Message-ID、收件人和时间窗查邮件服务器或网关日志；必要时用队列 ID 串联 SMTP 会话。须取得服务器已接受该邮件的记录。取得后导入证据并在续接快照重跑调查。",
  "relation:cross_source_causality": "选取两个不同来源的记录，逐项比对 Message-ID、链接标识、会话 ID、终端或进程标识，并核对时间顺序。仅有时间相邻时，请记录为证据不足。",
};
const roleLabels = { viewer: "查看者", analyst: "分析员", compliance_reviewer: "合规复核员" };
const findingLabels = { supported: "证据支持", contradicted: "证据反驳", insufficient: "证据不足" };
const reviewDialog = get("review-dialog");
let reviewInput = null;
let reviewEvidence = new Map();

function reviewTitle(target) {
  if (target === "relation:cross_source_causality") return "跨来源事件因果关联";
  const [kind, key] = target.split(":");
  return (kind === "check" ? checkLabels[key] : gapLabels[key]) || key;
}

function reviewButton(text, handler) {
  const button = element("button", text, "ghost-btn small-btn");
  button.type = "button";
  button.addEventListener("click", handler);
  return button;
}

function focusReview(target) {
  switchTab("review");
  const heading = [...get("review-items").querySelectorAll("[data-review-target]")]
    .find((item) => item.dataset.reviewTarget === target);
  heading?.focus();
  heading?.scrollIntoView({ block: "nearest" });
}

function openReviewDialog(target, proposal = null) {
  if (reviewDialog.open) return;
  reviewInput = { target, proposal, snapshot, runId, id: crypto.randomUUID() };
  get("review-title").textContent = `${proposal ? "合规复核" : "记录核实结果"} · ${reviewTitle(target)}`;
  get("review-guidance").textContent = proposal
    ? `提交人 ${proposal.actor} · ${findingLabels[proposal.finding]} · ${proposal.notes}`
    : reviewGuidance[target] || "引用与本案件相关的已核验证据，并记录结论依据或待补证项。";
  const options = proposal ? { accept: "接受核实记录", return: "退回补证" } : findingLabels;
  get("review-outcome").replaceChildren(new Option("请选择", ""), ...Object.entries(options)
    .map(([value, label]) => new Option(label, value)));
  for (const id of ["review-refs", "review-ref-label", "review-evidence-picker"]) get(id).hidden = Boolean(proposal);
  const picker = get("review-evidence");
  picker.replaceChildren(new Option("选择本案已有证据", ""), ...[...reviewEvidence]
    .map(([ref, label]) => new Option(label, ref)));
  get("review-refs").value = "";
  get("review-notes").value = "";
  get("review-feedback").hidden = true;
  reviewDialog.showModal();
  get("review-outcome").focus();
}

function renderReviewItems(data) {
  const box = get("review-items");
  const account = get("review-account");
  account.textContent = data.account ? `${data.account.name} · ${roleLabels[data.account.role]}` : "本地预览";
  get("switch-account").hidden = !data.account;
  get("review-status").textContent = data.account
    ? "核实记录提交后由另一账户独立复核。系统结论以冻结快照和证据门控为准。"
    : "使用受控工作台的分析员或合规复核员账号，可提交或复核核实记录。";
  const byTarget = new Map();
  for (const item of data.items) {
    if (!byTarget.has(item.target)) byTarget.set(item.target, []);
    byTarget.get(item.target).push(item);
  }
  box.replaceChildren(...Object.entries(data.targets).map(([target, passed]) => {
    const card = element("section", "", "review-item");
    const head = element("div", "", "review-item-head");
    const title = element("h3", reviewTitle(target));
    title.dataset.reviewTarget = target;
    title.tabIndex = -1;
    head.append(title, element("span", passed ? "系统通过" : "系统待核实", "review-badge"));
    if (data.can_submit) head.append(reviewButton("记录核实", () => openReviewDialog(target)));
    card.append(head, element("p", reviewGuidance[target] || "核对原始记录并说明证据是否覆盖此项。", "muted small-text"));
    const records = byTarget.get(target) || [];
    if (!records.length) card.append(element("p", "尚未提交核实记录。", "muted small-text"));
    for (const item of records) {
      const entry = element("article", "", "review-record");
      const state = item.decision ? item.decision.outcome === "accept" ? "已复核" : "退回补证" : "待独立复核";
      entry.append(element("strong", `${findingLabels[item.finding]} · ${state}`),
        element("p", `${item.actor} · ${item.created_at}`, "muted small-text"),
        element("p", item.notes));
      if (item.evidence_refs.length) {
        const evidenceList = element("div", "", "claim-refs");
        evidenceList.append(...item.evidence_refs.map(reference));
        entry.append(evidenceList);
      }
      if (item.decision) {
        entry.append(element("p", `${item.decision.actor} · ${item.decision.created_at}`, "muted small-text"),
          element("p", item.decision.notes));
      } else if (data.can_decide && data.account.name !== item.actor) {
        entry.append(reviewButton("复核记录", () => openReviewDialog(target, item)));
      }
      card.append(entry);
    }
    return card;
  }));
}

async function loadReviews(selectedView = view) {
  const id = snapshot;
  try {
    const data = await request(`${reviewApi}/${id}`);
    if (selectedView !== view || data.run_id !== runId) return;
    renderReviewItems(data);
  } catch (error) {
    if (selectedView === view) get("review-status").textContent = error.message;
  }
}

get("review-close").addEventListener("click", () => reviewDialog.close());
get("review-evidence").addEventListener("change", (event) => {
  const field = get("review-refs");
  const existing = new Set(field.value.split(/\s+/).filter(Boolean));
  if (event.target.value) existing.add(event.target.value);
  field.value = [...existing].join("\n");
  event.target.value = "";
});
get("review-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const input = reviewInput;
  if (!input || input.snapshot !== snapshot || input.runId !== runId) return;
  const outcome = get("review-outcome").value;
  const notes = get("review-notes").value.trim();
  const feedback = get("review-feedback");
  const save = get("review-save");
  const refsToSubmit = get("review-refs").value.split(/\s+/).filter(Boolean);
  if (notes.length < 12 || (!input.proposal && (refsToSubmit.length > 8 || refsToSubmit.some((ref) => !refs.test(ref))))) {
    feedback.textContent = "请填写至少 12 字的说明，并检查证据引用格式与数量。";
    feedback.hidden = false;
    return;
  }
  const endpoint = `${reviewApi}/${input.snapshot}`;
  save.disabled = true;
  feedback.hidden = true;
  try {
    if (input.proposal) {
      await request(`${endpoint}/${input.proposal.id}/decision`, { run_id: input.runId, outcome, notes });
    } else {
      await request(endpoint, {
        id: input.id, run_id: input.runId, target: input.target, finding: outcome, notes, evidence_refs: refsToSubmit,
      });
    }
    if (input === reviewInput) reviewDialog.close();
    if (input.snapshot === snapshot) await loadReviews();
  } catch (error) {
    if (input === reviewInput) {
      feedback.textContent = error.message;
      feedback.hidden = false;
    }
  } finally {
    save.disabled = false;
  }
});

async function openCase(id, focus = false) {
  if (!ids.test(id)) return;
  const currentView = ++view;
  snapshot = id;
  runId = "";
  reviewEvidence = new Map();
  if (reviewDialog.open) reviewDialog.close();
  get("review-items").replaceChildren();
  get("review-account").textContent = "";
  get("review-status").textContent = "等待调查结果。";
  timelineOffset = 0;
  selectedNodeId = "";
  selectedConnection = "";
  mapViewport = null;
  get("graph-selection").hidden = true;
  stopReplay();
  notice("正在打开案件…");
  renderCaseButtons();

  get("case-view").hidden = true;
  get("evidence-inspector").hidden = true;
  get("empty").hidden = true;
  get("insp-ref").textContent = "—";
  get("evidence").textContent = "选择图谱节点、时间线事件或主张引用以核对原始证据。";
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

    for (const item of graphData?.evidence || []) {
      if (refs.test(item.evidence_ref) && !reviewEvidence.has(item.evidence_ref)) {
        reviewEvidence.set(item.evidence_ref, `${item.input_name || item.kind} · ${item.evidence_ref}`);
      }
    }
    currentGraphModel = buildGraphModel(graphData, tlItems || []);
    replayStep = currentGraphModel.maxStep;
    get("case-view").hidden = false;
    renderSwimlane();
    get("tab-meta").textContent = `${currentGraphModel.nodes.length} 个节点 · ${currentGraphModel.edgeCount} 条连接`;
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

    for (const [key, label] of Object.entries(checkLabels)) {
      const ok = Boolean(decision.checklist[key]);
      addFact(facts, label, ok ? "通过 ✓" : "待核实", ok, `check:${key}`);
    }

    const gaps = get("gaps");
    const blocking = decision.blocking_gaps || [];
    const recommendations = decision.recommended_evidence || [];
    gaps.replaceChildren();
    gaps.hidden = !blocking.length && !recommendations.length;
    if (blocking.length) gaps.append(element("strong", "阻断结案缺口"));
    for (const code of blocking) {
      const row = element("div", "", "gap-review-row");
      row.append(element("span", gapLabels[code] || code), reviewButton("核实缺口", () => focusReview(`gap:${code}`)));
      gaps.append(row);
    }
    for (const recommendation of recommendations) {
      const row = element("div", `建议补充 · ${recommendationLabels[recommendation] || recommendation}`, "gap-review-row");
      if (recommendation === "verify causal linkage between temporally adjacent cross-source events") {
        row.append(reviewButton("核实关联", () => focusReview("relation:cross_source_causality")));
      }
      gaps.append(row);
    }
    const reviewLoad = loadReviews(currentView);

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

    const [pkg] = await Promise.all([request(`${api}/${id}/package`).catch(() => null), reviewLoad]);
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
  get("authentication").hidden = true;
  get("switch-account").hidden = !token;
  notice();
  loadCases(0, query().get("snapshot"));
});
get("switch-account").addEventListener("click", () => {
  showError({ status: 401, message: "" });
  if (reviewDialog.open) reviewDialog.close();
  get("token").focus();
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
    get("workspace-mode").textContent = config.mode === "controlled" ? "受控工作台" : "本地工作台";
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
