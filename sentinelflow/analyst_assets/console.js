"use strict";

const get = (id) => document.getElementById(id);
const api = "/api/v1/cases";
const pageSize = 20;
const ids = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const refs = /^(?:[0-9a-f-]+:[1-9][0-9]*|scenario:sha256:[0-9a-f]{64})$/;
const selection = new URLSearchParams(location.search).get("snapshot");
let token = "";
let snapshot = "";
let runId = "";
let view = 0;
let list = 0;
let evidence = 0;
let listOffset = null;
let timelineOffset = 0;
let timelineRequest = 0;

function element(tag, text = "", className = "") {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
}

function notice(text = "") {
  get("notice").textContent = text;
  get("notice").hidden = !text;
}

async function request(path) {
  const response = await fetch(path, {
    headers: token ? {Authorization: `Bearer ${token}`} : {},
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error"
  });
  if (!response.ok) {
    const messages = {401: "请输入有效的访问令牌。", 403: "当前账户没有访问权限。", 404: "该快照或调查记录不可用。", 409: "证据或报告未通过完整性校验。", 429: "请求过于频繁，请稍后重试。"};
    const body = await response.json().catch(() => ({}));
    const detail = body.detail === "Investigation run changed" ? "调查记录已更新，请刷新案件后再查看报告。" : "";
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
    get("cases").replaceChildren();
    get("case-view").hidden = true;
    get("empty").hidden = false;
    get("more-cases").hidden = true;
    get("authentication").hidden = false;
  }
  notice(error.message);
}

function pair(list, label, value) {
  const item = element("div");
  item.append(element("dt", label), element("dd", value));
  list.append(item);
}

function reference(ref) {
  if (!refs.test(ref)) return element("code", ref);
  const button = element("button", ref, "reference");
  button.type = "button";
  button.title = "核对证据";
  button.addEventListener("click", () => loadEvidence(ref));
  return button;
}

async function loadEvidence(ref) {
  const currentView = view;
  const currentEvidence = ++evidence;
  const panel = get("evidence");
  panel.textContent = "正在核验证据…";
  if (matchMedia("(max-width: 1080px)").matches) panel.scrollIntoView({block: "nearest"});
  try {
    const data = await request(`${api}/${snapshot}/evidence/${encodeURIComponent(ref)}`);
    if (currentView !== view || currentEvidence !== evidence) return;
    const details = element("dl");
    const origin = data.catalog?.origin;
    pair(details, "引用", ref);
    pair(details, "当前完整性", ({verified: "已验证", failed: "验证失败", missing: "不可用"})[data.integrity_status] || data.integrity_status);
    pair(details, "来源文件", origin?.input_name || data.input_name || "—");
    pair(details, "行号", origin?.line ? String(origin.line) : "—");
    if (data.catalog?.byte_sha256) pair(details, "SHA-256", data.catalog.byte_sha256);
    panel.replaceChildren(details);
  } catch (error) {
    if (currentView === view && currentEvidence === evidence) {
      panel.textContent = error.message;
      if (error.status === 401) showError(error);
    }
  }
}

async function loadTimeline(offset, selectedView = view) {
  const currentRequest = ++timelineRequest;
  const data = await request(`${api}/${snapshot}/timeline?limit=${pageSize}&offset=${offset}`);
  if (selectedView !== view || currentRequest !== timelineRequest) return;
  timelineOffset = offset;
  const rows = data.items.map((item) => {
    const row = element("tr");
    row.append(element("td", item.occurred_at || "—", "mono"), element("td", item.event_type),
      element("td", item.source_type));
    const cell = element("td");
    cell.append(reference(item.evidence_ref));
    row.append(cell);
    return row;
  });
  get("timeline").replaceChildren(...rows);
  get("previous").disabled = offset === 0;
  get("next").disabled = data.next_offset === null;
}

async function openCase(id) {
  if (!ids.test(id)) return;
  const currentView = ++view;
  snapshot = id;
  runId = "";
  timelineOffset = 0;
  notice();
  for (const button of get("cases").querySelectorAll("button")) button.setAttribute("aria-current", String(button.value === id));
  get("case-view").hidden = true;
  get("empty").hidden = true;
  get("evidence").textContent = "选择时间线事件或主张引用。";
  get("report-text").textContent = "";
  get("report-content").hidden = true;
  get("verify-report").disabled = true;
  try {
    const data = await request(`${api}/${id}`);
    if (currentView !== view) return;
    const url = new URL(location.href);
    url.searchParams.set("snapshot", id);
    history.replaceState(null, "", url);
    get("case-title").textContent = data.case_id || "案件快照";
    get("snapshot-label").textContent = id;
    const verdict = get("verdict");
    verdict.textContent = "未调查";
    delete verdict.dataset.state;
    get("facts").replaceChildren();
    pair(get("facts"), "快照状态", data.snapshot_status === "frozen" ? "已冻结" : data.snapshot_status);
    get("gaps").textContent = "";
    get("gaps").hidden = true;
    get("claims").replaceChildren(element("li", "此快照暂无调查主张。"));
    await loadTimeline(0, currentView);
    if (currentView !== view) return;
    get("case-view").hidden = false;
    if (data.snapshot_status !== "frozen") return;
    const analysis = await request(`${api}/${id}/analysis`).catch((error) => {
      if (error.status !== 404) throw error;
      return null;
    });
    if (currentView !== view || !analysis) return;
    runId = analysis.run_id;
    const decision = analysis.sufficiency;
    verdict.dataset.state = decision.verdict;
    verdict.textContent = ({supported: "证据支持", needs_verification: "待核实", not_supported_by_current_evidence: "现有证据不支持"})[decision.verdict] || decision.verdict;
    for (const [key, label] of Object.entries({
      key_facts_grounded: "关键事实", source_coverage_complete: "来源覆盖",
      independent_corroboration: "独立佐证", no_unresolved_conflicts: "无未解决冲突"
    })) pair(get("facts"), label, decision.checklist[key] ? "通过" : "待核实");
    get("gaps").textContent = (decision.blocking_gaps || []).join(" · ");
    get("gaps").hidden = !get("gaps").textContent;
    const categories = new Map(analysis.hypotheses.map((hypothesis) => [hypothesis.hypothesis_id, hypothesis.kind]));
    const labels = {
      endpoint_compromise: "端点失陷", account_compromise: "账户失陷", benign_routine: "正常活动",
      false_correlation: "错误关联", insufficient_visibility: "可见性不足"
    };
    const types = {supporting: "支持", refuting: "反驳", contextual: "上下文", gap_note: "证据缺口"};
    const items = analysis.claims.map((claim) => {
      const item = element("li");
      const citations = element("div", "", "claim-refs");
      citations.append(...claim.evidence_refs.map(reference));
      const kind = categories.get(claim.hypothesis_id);
      item.append(element("span", `${labels[kind] || kind} · ${types[claim.claim_type] || claim.claim_type}`, "claim-type"),
        element("span", claim.statement), citations);
      return item;
    });
    if (items.length) get("claims").replaceChildren(...items);
    get("verify-report").disabled = false;
  } catch (error) {
    if (currentView === view) showError(error);
  }
}

async function loadCases(offset = 0) {
  const currentList = ++list;
  get("more-cases").disabled = true;
  try {
    const data = await request(`${api}?limit=${pageSize}&offset=${offset}`);
    if (currentList !== list) return;
    if (!offset) get("cases").replaceChildren();
    for (const item of data.items) {
      const id = item.snapshot_id;
      const button = element("button", item.case_id || "案件快照", "case-button");
      button.type = "button";
      button.value = id;
      button.setAttribute("aria-current", String(snapshot === id));
      button.append(element("small", `${id.slice(0, 8)} · ${item.created_at.slice(0, 10)}`, "mono"));
      button.addEventListener("click", () => openCase(id));
      get("cases").append(button);
    }
    listOffset = data.next_offset;
    get("more-cases").hidden = listOffset === null;
    if (!offset && (snapshot || (selection && ids.test(selection)) || data.items.length)) {
      await openCase(snapshot || (selection && ids.test(selection) ? selection : data.items[0].snapshot_id));
    } else if (!offset) {
      get("empty").hidden = false;
    }
  } catch (error) {
    if (currentList === list) showError(error);
  } finally {
    if (currentList === list) get("more-cases").disabled = false;
  }
}

get("reload").addEventListener("click", () => { notice(); loadCases(); });
get("more-cases").addEventListener("click", () => { if (listOffset !== null) loadCases(listOffset); });
get("connect").addEventListener("click", () => {
  token = get("token").value.trim();
  snapshot = "";
  ++view;
  get("case-view").hidden = true;
  get("cases").replaceChildren();
  get("token").value = "";
  notice();
  loadCases();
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
  get("report-status").textContent = "正在验证报告…";
  get("report-text").textContent = "";
  try {
    const data = await request(`${api}/${snapshot}/report?expected_run_id=${encodeURIComponent(runId)}`);
    if (selectedView !== view) return;
    get("report-status").textContent = "已核对报告、冻结快照与证据引用。";
    get("report-text").textContent = data.report_markdown;
  } catch (error) {
    if (selectedView === view) {
      get("report-status").textContent = error.message;
      if (error.status === 401) showError(error);
    }
  }
});

loadCases();
