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
  identity_target_not_supplied: "缺少 LANL 身份调查范围",
  identity_target_success_unobserved: "所选切片中未找到匹配的成功登录",
  identity_independent_corroboration_unavailable: "缺少独立的身份或主机会话佐证",
  identity_conflicting_source_records: "LANL 来源行存在冲突",
  smtp_acceptance_unobserved: "缺少邮件服务器接收记录（SMTP）",
  independent_corroboration_unobserved: "缺少独立来源佐证",
  scoped_investigation_chain_unverified: "邮件、身份与终端事件的关联待核实",
  scenario_assignment_unresolved: "收件人与终端的关联待核实",
  scenario_assignment_missing_or_invalid: "尚未提供收件人与终端的归属证据",
  scenario_link_unmatched: "邮件链接与访问记录尚未匹配",
  scenario_link_access_unobserved: "未观察到邮件链接访问",
  process_creation_unobserved: "未观察到进程创建记录",
  network_connection_unobserved: "未观察到网络连接记录",
  source_evidence_unavailable: "缺少原始证据",
  unverified_source_evidence: "原始证据待核验",
};
const recommendationLabels = {
  "collect missing cross-layer telemetry (endpoint Sysmon/Wazuh or email gateway records)": "补充终端或邮件网关记录，核实跨来源活动",
  "verify message-id and tracking link mapping in email gateway audit logs": "在邮件网关日志中核对邮件编号与追踪链接的对应关系",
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
  const ndjson = payload instanceof Blob;
  if (payload) headers["Content-Type"] = ndjson ? "application/x-ndjson" : "application/json";
  const response = await fetch(path, {
    headers,
    method: payload ? "POST" : "GET",
    body: ndjson ? payload : payload ? JSON.stringify(payload) : undefined,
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
    const quality = body.detail?.code === "lanl_import_incomplete" ? body.detail : null;
    const detail = quality ? `导入未保存。接收 ${quality.accepted} · 重复 ${quality.duplicate} · 冲突 ${quality.conflict} · 拒收 ${quality.rejected}` : {
      "Investigation run changed": "调查记录已更新，请刷新案件后再查看报告。",
      lanl_upload_limit: "LANL 上传上限为 4 MiB。",
      lanl_row_limit: "请提供 1 至 2,000 条 LANL JSONL 记录。",
      invalid_lanl_scenario: "请检查账号、主机方向和数据集相对秒。",
      exercise_not_ready: "所选演练尚未完成回放。请重新选择数据来源。",
      exercise_evidence_incomplete: "演练数据未通过核验，请选择其他来源或生成新的演练数据。",
      submission_conflict: "提交编号已被使用，请重新打开案件表单。",
      intake_read_only: "当前工作台为只读模式。",
      "This finding requires verified evidence": "该核实结果需要引用已核验的证据。",
      "A scoped SMTP acceptance record is required": "需要本案邮件与收件人的真实 SMTP 接收记录。",
      "Causal review requires records from two different sources": "因果核实须引用两个不同来源的本案证据。",
      "Review writing is disabled": "当前工作台尚未启用评测写入。",
      "Review evidence references must be unique": "每条证据引用只能添加一次。",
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
    if (reviewDialog.open) reviewDialog.close();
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
    if (sha) addEvRow(dl, "Byte SHA-256", sha, true);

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
const graphNodeMarks = {email: "邮", identity: "身", endpoint: "端", network: "网"};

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
  let rawNodes = graphData?.nodes || [];
  let rawEdges = graphData?.edges || [];
  const scoped = graphData?.review?.find((row) => row.reason === "identity_target_scope");
  if (scoped) {
    const scopeRefs = new Set(scoped.evidence_refs);
    rawEdges = rawEdges.map((edge) => ({ ...edge, evidence_refs: edge.evidence_refs.filter((ref) => scopeRefs.has(ref)) }))
      .filter((edge) => edge.evidence_refs.length);
    const included = new Set(rawEdges.flatMap((edge) => [edge.from, edge.to]));
    rawNodes = rawNodes.filter((node) => included.has(node.entity_id)).map((node) => ({
      ...node, evidence_refs: node.evidence_refs.filter((ref) => scopeRefs.has(ref)),
    }));
  }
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
      tone: "indigo",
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

function roundedConnection(points) {
  const route = points.filter(([x, y], i) => !i || x !== points[i - 1][0] || y !== points[i - 1][1]);
  let path = `M ${route[0].join(" ")}`;
  for (let i = 1; i < route.length - 1; i++) {
    const [px, py] = route[i - 1], [x, y] = route[i], [nx, ny] = route[i + 1];
    const before = Math.hypot(x - px, y - py);
    const after = Math.hypot(nx - x, ny - y);
    const radius = Math.min(13, before / 2, after / 2);
    path += ` L ${x + (px - x) * radius / before} ${y + (py - y) * radius / before}`;
    path += ` Q ${x} ${y} ${x + (nx - x) * radius / after} ${y + (ny - y) * radius / after}`;
  }
  return `${path} L ${route.at(-1).join(" ")}`;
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
    const middle = (fromTrack + toTrack) / 2;
    return `M ${x1} ${y1} C ${middle} ${y1}, ${middle} ${y2}, ${x2} ${y2}`;
  }
  return roundedConnection([[x1, y1], [fromTrack, y1], [fromTrack, connection.track],
    [toTrack, connection.track], [toTrack, y2], [x2, y2]]);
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
    const mark = svgEl("text", { x: x + 25, y: y + 27, class: "map-node-mark", "aria-hidden": "true" });
    mark.textContent = graphNodeMarks[node.layer];
    const meta = svgEl("text", { x: x + 47, y: y + 19, class: "map-node-meta", fill: tone });
    meta.textContent = `T${node.step} · ${node.sub}`;
    const label = svgEl("text", { x: x + 47, y: y + 38, class: "map-node-title" });
    const characters = [...node.label];
    label.textContent = characters.length > 9 ? `${characters.slice(0, 8).join("")}…` : node.label;
    group.append(title, svgEl("rect", {
      x, y, width: NODE_WIDTH, height: NODE_HEIGHT, rx: 9, class: "node-rect",
      fill: "var(--surface)", stroke: selected ? "#D88B44" : tone, "stroke-width": selected ? 2.5 : 1.4,
    }), svgEl("rect", { x: x + 10, y: y + 11, width: 30, height: 30, rx: 7, class: "map-node-icon" }), mark, meta, label);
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
      element("td", item.occurred_at || (item.dataset_second !== undefined ? `LANL +${item.dataset_second}s · 原始行 ${item.source_line}` : "—"), "mono"),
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
  addFact(metaBox, "Package SHA-256", pkg.package_sha256 || "—");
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
const roleLabels = {
  viewer: "查看者", analyst: "分析员", compliance_reviewer: "合规复核员", case_admin: "案件管理员",
};
const findingLabels = { supported: "证据支持", contradicted: "证据反驳", insufficient: "证据不足" };
const reviewDialog = get("review-dialog");
let reviewInput = null;
let reviewEvidence = new Map();
let reviewFocusTarget = "";
let reviewRequest = 0;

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

function focusReviewHeading(target) {
  const heading = [...get("review-items").querySelectorAll("[data-review-target]")]
    .find((item) => item.dataset.reviewTarget === target);
  if (!heading) return;
  reviewFocusTarget = "";
  heading.focus({ preventScroll: true });
  heading.scrollIntoView({ block: "nearest" });
}

function focusReview(target) {
  switchTab("review");
  reviewFocusTarget = target;
  focusReviewHeading(target);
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
  const status = get("review-status");
  if (!data.account) {
    status.textContent = "当前为本地预览。请在受控工作台使用已授权的账户处理核实记录。";
  } else if (!data.write_enabled) {
    status.textContent = "评测写入尚未启用。可以查看已有核实记录。";
  } else if (data.can_submit || data.can_decide) {
    status.textContent = "核实记录由另一账户独立复核。系统结论以冻结快照和证据门控为准。";
  } else {
    status.textContent = "当前账户可查看核实记录。";
  }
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
      entry.dataset.reviewId = item.id;
      entry.tabIndex = -1;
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

async function loadReviews(selectedView = view, savedId = "") {
  const id = snapshot;
  const selectedRun = runId;
  const generation = ++reviewRequest;
  try {
    const data = await request(`${reviewApi}/${id}?run_id=${encodeURIComponent(selectedRun)}`);
    if (generation !== reviewRequest || selectedView !== view || data.run_id !== selectedRun) return;
    renderReviewItems(data);
    if (get("panel-review").hidden) return;
    const record = savedId && get("review-items").querySelector(`[data-review-id="${savedId}"]`);
    if (record) {
      record.focus({ preventScroll: true });
      record.scrollIntoView({ block: "nearest" });
    } else if (reviewFocusTarget) {
      focusReviewHeading(reviewFocusTarget);
    }
  } catch (error) {
    if (generation !== reviewRequest || selectedView !== view) return;
    get("review-status").textContent = error.message;
    if (error.status === 401) showError(error);
  }
}

get("review-close").addEventListener("click", () => reviewDialog.close());
reviewDialog.addEventListener("close", () => {
  if (!reviewDialog.open) reviewInput = null;
});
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
  if (save.disabled) return;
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
    if (input === reviewInput) {
      reviewDialog.close();
      showToast(input.proposal ? "复核决定已保存。" : "核实结果已提交，等待独立复核。");
    }
    if (input.snapshot === snapshot && input.runId === runId) {
      await loadReviews(view, input.proposal?.id || input.id);
    }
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
  get("identity-observation").hidden = true;
  get("identity-observation").replaceChildren();
  get("timeline-clock").textContent = "UTC";
  runId = "";
  reviewEvidence = new Map();
  reviewFocusTarget = "";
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
    get("snapshot-meta").textContent = data.snapshot_sha256 ? `sha256:${data.snapshot_sha256}` : "";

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
    const login = analysis.hypotheses.find((item) => item.kind === "identity_network_logon");
    if (login) {
      get("timeline-clock").textContent = "UTC / LANL 相对秒";
      const field = get("identity-observation");
      const citations = analysis.claims.filter((claim) => claim.hypothesis_id === login.hypothesis_id)
        .flatMap((claim) => claim.evidence_refs).filter((ref) => !ref.startsWith("scenario:"));
      field.replaceChildren(element("strong", login.status === "supported" ? "已观察到指定跨主机网络登录" : "指定网络登录待核实"),
        ...[...new Set(citations)].map(reference));
      const target = graphData?.scenario?.identity_target;
      if (target) field.append(element("span",
        `${target.account} · ${target.source_host} → ${target.destination_host} · LANL +${target.dataset_second}s`, "muted"));
      field.hidden = false;
    }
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
      identity_network_logon: "跨主机网络登录",
      benign_routine: "正常活动",
      false_correlation: "错误关联",
      insufficient_visibility: "可见性不足",
    };
    const types = { supporting: "支持", refuting: "反驳", contextual: "上下文", gap_note: "证据缺口" };
    const categories = new Map(analysis.hypotheses.map((h) => [h.hypothesis_id, h.kind]));
    const claimsByHypothesis = new Map();
    for (const claim of analysis.claims) {
      const key = claim.hypothesis_id;
      if (!claimsByHypothesis.has(key)) claimsByHypothesis.set(key, new Map());
      const byType = claimsByHypothesis.get(key);
      if (!byType.has(claim.claim_type)) byType.set(claim.claim_type, []);
      byType.get(claim.claim_type).push(claim);
    }
    const claimNodes = [...claimsByHypothesis].map(([id, byType]) => {
      const kind = categories.get(id);
      const hypothesis = element("li", "", "claim-hypothesis");
      hypothesis.append(element("h3", labels[kind] || kind || "未归类主张"));
      const orderedTypes = new Set([...Object.keys(types), ...byType.keys()]);
      for (const type of orderedTypes) {
        const claims = byType.get(type);
        if (!claims) continue;
        const group = element("section", "", "claim-relationship");
        group.append(element("h4", types[type] || type, "claim-type"));
        for (const claim of claims) {
          const item = element("article", "", "claim-statement");
          item.append(element("p", claim.statement));
          const citations = element("div", "", "claim-citations");
          for (const ref of claim.evidence_refs) {
            const citation = element("div", "", "claim-citation");
            citation.append(reference(ref));
            if (ref.startsWith("scenario:")) citation.append(element("span", "场景配置", "muted small-text"));
            citations.append(citation);
          }
          if (citations.childElementCount) item.append(citations);
          group.append(item);
        }
        hypothesis.append(group);
      }
      return hypothesis;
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
  get("token").focus();
});
get("token").addEventListener("keydown", (event) => { if (event.key === "Enter") get("connect").click(); });

function paginate(offset) {
  const selectedView = view;
  loadTimeline(offset, selectedView).catch((error) => { if (selectedView === view) showError(error); });
}
get("previous").addEventListener("click", () => paginate(Math.max(0, timelineOffset - pageSize)));
get("next").addEventListener("click", () => paginate(timelineOffset + pageSize));

// Render the Markdown emitted by the report generator using text-only DOM nodes.
function renderReportMarkdown(markdown) {
  const fragment = document.createDocumentFragment();
  const appendInline = (container, text) => {
    let cursor = 0;
    for (const match of text.matchAll(/`([^`]+)`|\*\*([^*]+)\*\*/g)) {
      container.append(document.createTextNode(text.slice(cursor, match.index)));
      container.append(match[1] !== undefined ? element("code", match[1]) : element("strong", match[2]));
      cursor = match.index + match[0].length;
    }
    container.append(document.createTextNode(text.slice(cursor)));
  };

  let list = null;
  let lastItem = null;
  let nested = null;
  let paragraph = [];
  function flushParagraph() {
    if (!paragraph.length) return;
    const block = element("p");
    appendInline(block, paragraph.join(" "));
    fragment.append(block);
    paragraph = [];
  }

  for (const line of markdown.split(/\r?\n/)) {
    const heading = /^(#{1,6})\s+(.+)$/.exec(line);
    const bullet = /^( *)(?:-|\*|\+)\s+(.+)$/.exec(line);
    if (bullet) {
      flushParagraph();
      if (!list) {
        list = element("ul");
        fragment.append(list);
      }
      const item = element("li");
      appendInline(item, bullet[2]);
      if (bullet[1].length >= 2 && lastItem) {
        if (!nested) {
          nested = element("ul");
          lastItem.append(nested);
        }
        nested.append(item);
      } else {
        list.append(item);
        lastItem = item;
        nested = null;
      }
      continue;
    }
    list = lastItem = nested = null;
    if (heading) {
      flushParagraph();
      const title = element(`h${Math.min(heading[1].length + 2, 6)}`);
      appendInline(title, heading[2]);
      fragment.append(title);
    } else if (line.trim()) {
      paragraph.push(line.trim());
    } else {
      flushParagraph();
    }
  }
  flushParagraph();
  return fragment;
}

get("verify-report").addEventListener("click", async () => {
  const selectedView = view;
  get("report-content").hidden = false;
  get("report-status").textContent = "正在核验冻结快照、run_id 与证据引用…";
  get("report-text").textContent = "";
  try {
    const data = await request(`${api}/${snapshot}/report?expected_run_id=${encodeURIComponent(runId)}`);
    if (selectedView !== view) return;
    get("report-status").textContent = `✓ 已核验报告、冻结快照与证据引用（package_sha256: ${data.package_sha256}）`;
    get("report-text").replaceChildren(renderReportMarkdown(data.report_markdown));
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
  const lanl = module.id === "lanl_auth";
  get("intake-lanl").hidden = !lanl;
  get("intake-exercise").hidden = lanl;
  if (lanl) {
    if (!submitting) get("submit-intake").disabled = false;
    return;
  }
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
  const lanl = input.module === "lanl_auth";
  const file = get("lanl-file").files[0];
  const seconds = get("lanl-second").value;
  const target = {
    account: get("lanl-account").value.trim(), source_host: get("lanl-source-host").value.trim(),
    destination_host: get("lanl-destination-host").value.trim(), dataset_second: Number(seconds),
  };
  if (lanl && (!file || !seconds || !Number.isSafeInteger(target.dataset_second) || target.dataset_second < 0
      || !target.account || !target.source_host || !target.destination_host || target.source_host === target.destination_host)) {
    intakeStatus("请选择日志文件，并填写账号、两台不同的主机和有效的相对秒。", true);
    return;
  }
  if (lanl && file.size > 4 * 1024 * 1024 - 2048) {
    intakeStatus("LANL 上传上限为 4 MiB（含调查范围）。", true);
    return;
  }
  const scenario = { kind: "lanl_identity", case_id: name, target };
  const key = JSON.stringify(lanl ? scenario : input);
  if (pendingSubmission?.key !== key || pendingSubmission.file !== (lanl ? file : null)) {
    pendingSubmission = { key, file: lanl ? file : null, id: crypto.randomUUID() };
  }
  submitting = true;
  get("intake-fields").disabled = get("close-intake").disabled = get("submit-intake").disabled = true;
  intakeStatus("正在导入证据并生成调查结果…");
  try {
    const result = lanl
      ? await request(`${intakeApi}/lanl?request_id=${pendingSubmission.id}`, new Blob([JSON.stringify(scenario), "\n", file]))
      : await request(`${intakeApi}/submissions`, { ...input, request_id: pendingSubmission.id });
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
