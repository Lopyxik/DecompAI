"use strict";

const byId = id => document.getElementById(id);
const stageNames = [
  ["context", "Имя и команды в содержимом", "STATIC"],
  ["database_hash", "База SHA-256", "Индикаторы"],
  ["external_yara", "Загруженные правила", "YARA"],
  ["certificate_lookup", "Блок-лист сертификатов", "CSCB"],
  ["headers", "Структура файла", "PE"],
  ["imports", "Таблица импорта", "IAT"],
  ["strings", "Строки файла", "ASCII / UTF-16"],
  ["disassembly", "Дизассемблирование", "ASM"],
  ["ghidra", "Углублённый разбор", "Ghidra"],
];
const stateNames = {
  waiting: ["·", "Ожидание"], skipped: ["–", "Пропущено"],
  completed: ["✓", "Выполнено"], partial: ["~", "Частично"], failed: ["!", "Ошибка"],
  timeout: ["!", "Лимит времени"], limit: ["!", "Лимит ресурсов"], unavailable: ["–", "Недоступно"],
};
let report = null;
let busy = false;
let selectedFile = null;
let deepMode = false;
let engine = null;
let functionJob = null;
const functionErrors = new Map();

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}
function empty(text) { return element("p", text, "empty"); }
function formatSize(size) {
  if (size == null) return "—";
  if (size < 1024) return size + " Б";
  const mb = size >= 1048576;
  return (size / (mb ? 1048576 : 1024)).toLocaleString("ru-RU", { maximumFractionDigits: 2 }) + (mb ? " МиБ" : " КиБ");
}
function hex(value) { return value == null ? "—" : "0x" + value.toString(16).toUpperCase(); }
function capitalize(value) { return value.charAt(0).toUpperCase() + value.slice(1); }
function usePanel(id) {
  for (const tab of document.querySelectorAll(".tab")) {
    const active = id === tab.dataset.panel;
    tab.classList.toggle("active", active);
    tab.setAttribute("aria-pressed", String(active));
    byId(tab.dataset.panel).hidden = !active;
  }
}
for (const tab of document.querySelectorAll(".tab")) tab.onclick = () => usePanel(tab.dataset.panel);
for (const link of document.querySelectorAll('a[href="#stages"]')) link.onclick = () => usePanel("detection");

function showStages() {
  const rows = stageNames.map(([key, label, code]) => {
    const status = report ? report.stages[key] || "skipped" : "waiting";
    const [icon, name] = stateNames[status] || ["!", status];
    const row = element("div", undefined, "stage");
    const title = element("span", label);
    title.append(element("code", code));
    const badge = element("span", undefined, "state " + status);
    badge.append(element("b", icon), name);
    row.append(title, badge);
    return row;
  });
  byId("stages").replaceChildren(...rows);
  byId("stage-summary").textContent = stageNames.length + " этапов";
}

function sourceLink(label, address) {
  const link = element("a", label);
  if (address.startsWith("https://")) {
    link.href = address;
    link.target = "_blank";
    link.rel = "noreferrer";
  }
  return link;
}
function jumpToFinding(id) {
  usePanel("evidence");
  const node = byId("proof-" + id);
  node.open = true;
  node.querySelector("summary").focus();
  node.scrollIntoView({block: "center"});
}
function showDetection() {
  byId("notice").lastElementChild.textContent = report
    ? report.reason + (report.route === "needs_sandbox" ? " Песочница не запускалась." : "")
    : busy ? "Идёт статический анализ файла на этом компьютере."
           : "Файл анализируется на этом компьютере без запуска программы.";
  const matches = byId("matches");
  matches.replaceChildren();
  if (report && report.classes.length) {
    matches.append(element("h2", "Классификация угроз", "panel-title"));
    matches.append(element("p", report.classes.map(c => capitalize(c.name) + " · уверенность " + c.confidence).join(" / "), "empty"));
  }
  if (report?.findings.length) {
    const list = element("div", undefined, "finding");
    for (const finding of report.findings) {
      const line = element("div", undefined, "finding-body");
      const button = element("button", finding.rule + " →", "proof-link");
      button.onclick = () => jumpToFinding(finding.id);
      if (finding.family) line.append(element("strong", finding.family + " "));
      line.append(button, element("span", finding.strength, "tag"), element("p", finding.description));
      list.append(line);
    }
    matches.append(list);
  }
  if (report?.database?.storage) {
    const text = report.database.storage === "saved"
      ? "Результат сохранён в истории анализа PostgreSQL."
      : "Сохранение результата в PostgreSQL не завершилось.";
    matches.append(element("p", text, "empty"));
    const registration = report.database.hash_registration;
    if (registration) {
      const messages = {
        added: "SHA-256 добавлен в базу индикаторов: локальная эвристика DecompAI.",
        present: "SHA-256 уже есть в базе индикаторов. Источник: " + registration.source + ".",
        below_threshold: "Порог автодобавления SHA-256 в индикаторы: " + registration.threshold + " баллов.",
        failed: "Не удалось сохранить SHA-256 в базе индикаторов.",
      };
      if (messages[registration.status]) matches.append(element("p", messages[registration.status], "empty"));
    }
  }
  showStages();
}

function detailList(parent, title, items) {
  if (!items.length) return;
  const group = element("details", undefined, "detail-group");
  const list = element("ul");
  for (const value of items) list.append(element("li", value));
  group.append(element("summary", title + " (" + items.length + ")"), list);
  parent.append(group);
}
function showDetails() {
  const body = byId("detail-content");
  body.replaceChildren();
  if (!report) return body.append(empty("После проверки здесь появятся метаданные и структура файла."));
  const properties = report.properties || {};
  const pe = properties.pe || report.pe;
  const values = [
    ["Имя", report.filename], ["SHA-256", report.sha256 || "Не вычислен"],
    ["SHA-1", properties.hashes?.sha1 || "—"], ["MD5", properties.hashes?.md5 || "—"],
    ["Тип содержимого", properties.content_type || "—"],
    ["Размер", formatSize(report.size)], ["Формат", [pe.architecture, pe.image_kind].filter(Boolean).join(" ") || "Не определён"],
    ["Покрытие", report.input_reason],
  ];
  if (pe.entry_rva != null) values.push(["Точка входа (RVA)", hex(pe.entry_rva)]);
  if (pe.subsystem) values.push(["Подсистема", pe.subsystem]);
  if (pe.timestamp_utc) values.push(["Метка времени PE", pe.timestamp_utc + " · " + pe.timestamp_note]);
  if (pe.export_count != null) values.push(["Количество экспортов", String(pe.export_count)]);
  if (pe.overlay) values.push(["Overlay", hex(pe.overlay.offset) + " · " + formatSize(pe.overlay.size) + " · энтропия " + pe.overlay.entropy + " · область после секций, включая таблицу сертификатов"]);
  if (report.signature_check) {
    const labels = {verified: "Проверка пройдена", verification_failed: "Проверка не пройдена",
      unsigned: "Подпись отсутствует", unavailable: "Проверка недоступна",
      not_applicable: "Неприменимо", error: "Ошибка проверки"};
    values.push(["Подпись", (labels[report.signature_check.status] || report.signature_check.status) + " · " + report.signature_check.reason]);
  }
  const table = element("dl");
  for (const [label, value] of values) table.append(element("dt", label), element("dd", value));
  body.append(table);
  detailList(body, "Сертификаты в подписи", (report.certificates || []).map(c =>
    c.subject + " · " + c.issuer + " · SHA-256 " + c.sha256));

  detailList(body, "Секции PE", (pe.sections || []).map(s => s.name + " · " + s.rights + " · RVA " + hex(s.rva) + " · " + formatSize(s.raw_size) + " · virtual " + s.virtual_size + " · энтропия " + (s.entropy ?? "—")));
  detailList(body, "Импорты", (pe.imports || []).map(i => i.dll + "!" + (i.name || "#" + i.ordinal) + " · IAT " + hex(i.iat_rva)));
  detailList(body, "Экспорты", (pe.exports || []).map(e => (e.name || "#" + e.ordinal) + " · " + hex(e.rva) + (e.forwarder ? " → " + e.forwarder : "")));
  detailList(body, "Ресурсы", (pe.resources || []).map(r => r.type + " · " + r.name + " · язык " + r.language + " · " + formatSize(r.size)));
  detailList(body, "Потенциальные индикаторы", (properties.indicators || []).map(i => i.type + " · " + i.value + " · " + hex(i.offset)));
  if (properties.indicator_scope) body.append(empty(properties.indicator_scope));
  if (report.signature_check?.output) detailList(body, "Протокол проверки подписи", [report.signature_check.output]);
  detailList(body, "Декодированные команды (не выполнялись)", (report.decoded_commands || []).map(c => hex(c.source_offset) + " · " + c.text));
  detailList(body, "Ограничения контекстных проверок", report.context_notes || []);
  detailList(body, "Строки", (properties.strings || pe.strings || []).map(s => hex(s.offset) + " · " + s.encoding + " · " + s.text));
  detailList(body, "Ограничения и предупреждения", [...report.warnings, ...report.limits, ...(pe.parser_warnings || [])]);
}

function showEvidence() {
  const list = byId("evidence-content");
  list.replaceChildren();
  if (!report) return list.append(empty("После проверки здесь появятся сработавшие правила и связанные с ними байты."));
  if (!report.findings.length) return list.append(empty("В отчёте нет находок. " + report.reason));
  const evidence = new Map(report.evidence.map(e => [e.id, e]));
  for (const finding of report.findings) {
    const card = element("details", undefined, "finding");
    card.id = "proof-" + finding.id;
    const title = element("summary", finding.id + " · " + finding.rule);
    title.append(element("span", finding.strength, "tag"));
    const body = element("div", undefined, "finding-body");
    body.append(element("p", finding.description));
    const original = finding.metadata?.description;
    if (typeof original === "string" && original !== finding.description) {
      const details = element("details");
      details.append(element("summary", "Описание автора правила"), element("p", original));
      body.append(details);
    }
    if (finding.source) body.append(finding.source.startsWith("https://")
      ? sourceLink("Источник правила ↗", finding.source) : element("small", finding.source));
    for (const ref of finding.evidence_ids) {
      const ev = evidence.get(ref);
      const proof = element("div", undefined, "proof");
      proof.append(element("b", ev.id + " · " + ev.source), element("p", ev.fact));
      const coord = [];
      if (ev.offset != null) coord.push("Смещение " + hex(ev.offset));
      if (ev.rva != null) coord.push("RVA " + hex(ev.rva));
      if (ev.section) coord.push("Секция " + ev.section);
      if (coord.length) proof.append(element("code", coord.join(" · ")));
      if (ev.asm_reason) proof.append(element("small", ev.asm_reason));
      for (const site of ev.asm_sites || []) {
        proof.append(element("small", site.explanation));
        const lines = site.lines.map(r => [r.rva === site.rva ? ">" : " ", r.section, hex(r.rva), hex(r.offset), r.bytes, r.asm].join("  "));
        proof.append(element("pre", lines.join("\n")));
      }
      body.append(proof);
    }
    card.append(title, body);
    list.append(card);
  }
}

function showHeuristic() {
  const rating = report?.heuristic;
  const levels = {low: "Низкий", elevated: "Повышенный", high: "Высокий", very_high: "Очень высокий", unavailable: "Недостаточно данных"};
  byId("heuristic-score").textContent = rating?.score ?? "—";
  byId("heuristic-meter").className = "heuristic-meter " + (rating?.level || "unavailable");
  byId("heuristic-level").textContent = rating ? levels[rating.level] || "" : "";
  byId("heuristic-description").textContent = rating ? "Баллы подозрительных признаков, не вероятность заражения. Низкий балл не подтверждает безопасность." : (busy
    ? deepMode ? "Ghidra восстанавливает функции и связи вызовов. Лимит — 120 секунд." : "Собираем статические признаки файла…"
    : "Оценка подозрительных признаков появится после проверки файла.");
  const coverage = rating?.coverage;
  byId("heuristic-coverage").textContent = coverage
    ? "Покрытие эвристики: " + coverage.completed + " из " + coverage.total + " проверок завершено. " + (coverage.status === "limited"
      ? "Покрытие ограничено." : "Проверки завершены; скрытый и упакованный код может остаться недоступным.") : "";
  const breakdown = byId("heuristic-breakdown");
  breakdown.replaceChildren();
  if (rating) {
    const details = element("details");
    details.append(element("summary", "Из чего складывается рейтинг · методика v" + rating.version));
    details.append(empty("Повторения в одной группе не суммируются. Для YARA учитывается наибольший вес. Сведения о процессах и путях Windows доступны только из журнала событий."));
    if (!rating.contributions.length) details.append(empty("Баллы по доступным проверкам не начислены. Это не заключение о безопасности файла."));
    for (const item of rating.contributions) {
      const row = element("div", undefined, "score-row");
      row.append(element("b", (item.points > 0 ? "+" : "") + item.points), element("span", item.label));
      const refs = element("div");
      for (const id of item.finding_ids) {
        const link = element("button", id + " →", "proof-link");
        link.onclick = () => jumpToFinding(id);
        refs.append(link);
      }
      for (const fact of item.facts) refs.append(element("small", fact));
      row.append(refs);
      details.append(row);
    }
    if (rating.score === 0 && rating.raw_score < 0) details.append(empty("Сумма " + rating.raw_score + " баллов. Нижняя граница шкалы — 0."));
    if (rating.raw_score > 100) details.append(empty("Сумма " + rating.raw_score + " баллов ограничена шкалой 100."));
    if (coverage.gaps.length) details.append(empty("Не завершены полностью: " + coverage.gaps.join(", ") + "."));
    detailList(details, "Ограничения оценки", coverage.constraints);
    breakdown.append(details);
  }
  const native = ["x86", "AMD64"].includes(report?.pe?.architecture);
  byId("deep-analyze").disabled = busy || !report || !selectedFile || !engine?.available || !native;
  byId("deep-analyze").title = report && !native ? "Доступно для нативных x86/x64 PE" : "Статический анализ без запуска загруженной программы";
  byId("engine-status").textContent = busy && deepMode ? "Ghidra · анализируем код…" : engine?.available
    ? "Ghidra " + engine.version + " · до 120 с" : engine ? "Ghidra не настроена · см. README" : "Ghidra · проверяем доступность";
}

function renderFunctionCode(parent, fn) {
  if (fn?.assembly?.length) {
    const listing = element("details", undefined, "detail-group");
    listing.append(element("summary", fn.assembly_truncated ? "ASM · первые " + fn.assembly.length + " инструкций" : "ASM"),
      element("pre", fn.assembly.map(line => hex(line.rva) + "  " + line.asm).join("\n")));
    parent.append(listing);
  }
  if (fn?.decompiled) {
    const code = element("details", undefined, "detail-group");
    code.append(element("summary", fn.decompiled_truncated ? "C-псевдокод · сокращён" : "C-псевдокод"), element("pre", fn.decompiled));
    parent.append(code);
  } else parent.append(empty(fn?.decompile_error || "C-псевдокод ещё не получен. Запросите декомпиляцию этой функции."));
}

function paintFunctionRequest(slot) {
  const rva = Number(slot.dataset.rva);
  const result = report?.ghidra?.function_details?.[rva];
  const fn = result?.functions?.[0] || report?.ghidra?.functions?.find(item => item.rva === rva);
  slot.replaceChildren();
  const button = element("button", functionJob === rva ? "Декомпилируем…" : result ? "Повторить декомпиляцию" : "Декомпилировать по RVA", "proof-link");
  button.disabled = busy || !selectedFile || !engine?.available;
  button.hidden = result?.status === "completed";
  button.onclick = () => decompileFunction(rva);
  slot.append(button);
  const status = element("p", functionJob === rva ? "Получаем ASM и C-псевдокод выбранной функции. До 120 секунд."
    : functionErrors.get(rva) || result?.reason || "");
  status.setAttribute("role", "status");
  slot.append(status);
  if (result) detailList(slot, "Ограничения декомпиляции", result.limits || []);
  if (result?.log_tail) detailList(slot, "Протокол Ghidra", [result.log_tail]);
  renderFunctionCode(slot, fn);
}

function mountFunctionRequest(parent, node) {
  if (node.kind === "api" || !Number.isInteger(node.rva)) return;
  const slot = element("div", undefined, "function-request");
  slot.dataset.rva = node.rva;
  parent.append(slot);
  paintFunctionRequest(slot);
}

function refreshFunctionRequests() {
  document.querySelectorAll(".function-request").forEach(paintFunctionRequest);
}

async function decompileFunction(rva) {
  if (busy || !report || !selectedFile) return;
  const original = report;
  busy = true;
  functionJob = rva;
  functionErrors.delete(rva);
  byId("browse").disabled = true;
  showHeuristic();
  refreshFunctionRequests();
  try {
    const response = await fetch("/api/decompile", {method: "POST", headers: {
      "Content-Type": "application/octet-stream", "X-Report-Id": original.run_id,
      "X-Function-RVA": hex(rva),
    }, body: selectedFile});
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "Не удалось получить код функции.");
    if (report === original) {
      original.ghidra.function_details ||= {};
      original.ghidra.function_details[rva] = result;
    }
  } catch (err) {
    functionErrors.set(rva, err instanceof TypeError ? "Связь с анализатором прервана. Повторите запрос." : err.message);
  } finally {
    busy = false;
    functionJob = null;
    byId("browse").disabled = false;
    showHeuristic();
    refreshFunctionRequests();
  }
}

function showGhidra() {
  const body = byId("ghidra-content");
  body.replaceChildren();
  const deep = report?.ghidra;
  if (!deep) return body.append(empty("Загрузите файл и выберите «Углублённый анализ». Здесь появится граф вызовов. Код выбранной функции можно получить по кнопке «Декомпилировать по RVA»."));
  body.append(element("p", deep.reason, "notice"));
  if (deep.function_count != null) {
    body.append(empty("Всего функций с учётом внешних: " + deep.function_count + " · разобрано функций в файле: " + deep.exported_functions
      + " · разрешённых ссылок вызова: " + (deep.call_count ?? "—")
      + " · неразрешённых вызовов: " + deep.unresolved_calls));
    body.append(empty("ASM и C-псевдокод доступны по кнопке «Декомпилировать по RVA» в карточке функции. Ссылки вызовов не доказывают выполнение и значения аргументов."));
  }
  detailList(body, "Ограничения Ghidra", deep.limits || []);
  if (deep.log_tail) detailList(body, "Протокол ошибки Ghidra", [deep.log_tail]);
  const graphSlot = element("div");
  body.append(graphSlot);
  for (const fn of deep.functions || []) {
    const card = element("details", undefined, "finding");
    card.id = "ghidra-fn-" + fn.rva;
    card.append(element("summary", fn.name + " · RVA " + hex(fn.rva) + " · " + fn.calls.length + " ссылок вызовов"));
    const content = element("div", undefined, "finding-body");
    detailList(content, "Вызовы", fn.calls.map(c => hex(c.rva) + " → " + (c.library ? c.library + "!" : "") + c.name));
    mountFunctionRequest(content, fn);
    card.append(content);
    body.append(card);
  }
  if (["completed", "partial"].includes(deep.status)) renderCallGraph(graphSlot, deep, report.findings);
}

function updateReport(file) {
  let status = "Ожидание файла", tone = "";
  if (busy) { status = deepMode ? "Углублённый анализ Ghidra…" : "Анализируем файл…"; tone = "busy"; }
  if (report) {
    status = capitalize(report.verdict);
    if (report.findings.some(f => f.kind === "known_sample")) tone = "bad";
    else if (report.verdict === "признаков не обнаружено") tone = "good";
    else tone = "warn";
  }
  byId("status").lastElementChild.textContent = status;
  byId("status").className = tone;
  byId("gauge").className = "gauge " + tone;
  const count = report?.findings.length;
  byId("count").textContent = count ?? "—";
  const nouns = {one: "находка", few: "находки", many: "находок"};
  byId("gauge").lastElementChild.textContent = nouns[new Intl.PluralRules("ru").select(count ?? 0)];
  byId("filename").textContent = report?.filename || file?.name || "Файл не выбран";
  byId("digest").textContent = report?.sha256 || "—";
  byId("copy").hidden = !report?.sha256;
  byId("size").textContent = formatSize(report?.size ?? file?.size);
  byId("exports").hidden = !report;
  if (report) {
    const root = "/reports/" + report.run_id;
    byId("json-export").href = root + "/report.json";
    byId("txt-export").href = root + "/findings.txt";
  }
  showDetection();
  showDetails();
  showEvidence();
  showHeuristic();
  showGhidra();
}

function showError(text) {
  byId("error").textContent = text;
  byId("error").hidden = !text;
}
async function analyzeFiles(files, mode = "quick") {
  if (busy || !files.length) return;
  if (files.length !== 1) return showError("Выберите один файл для проверки.");
  const file = files[0];
  if (file.size > 32 * 1024 * 1024) return showError("Файл превышает лимит 32 МиБ. Выберите файл меньшего размера.");
  showError("");
  const previous = mode === "deep" ? report : null;
  selectedFile = file;
  functionErrors.clear();
  deepMode = mode === "deep";
  report = null;
  busy = true;
  byId("browse").disabled = true;
  usePanel("detection");
  updateReport(file);
  const start = performance.now();
  const tick = () => { byId("elapsed").textContent = ((performance.now() - start) / 1000).toFixed(1).replace(".", ",") + " с"; };
  tick();
  const timer = setInterval(tick, 150);
  try {
    const response = await fetch("/api/analyze", {method: "POST", headers: {
      "Content-Type": "application/octet-stream", "X-File-Name": encodeURIComponent(file.name),
      "X-Analysis-Mode": mode,
    }, body: file});
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "Ошибка анализа.");
    report = result;
    if (mode === "deep") usePanel("ghidra-panel");
  } catch (err) {
    report = previous;
    showError(err instanceof TypeError ? "Связь с локальным анализатором прервана. Повторите загрузку." : err.message);
  } finally {
    clearInterval(timer);
    if (report) tick(); else byId("elapsed").textContent = "";
    busy = false;
    byId("browse").disabled = false;
    updateReport();
  }
}
byId("browse").onclick = () => byId("file").click();
byId("deep-analyze").onclick = () => { if (selectedFile) analyzeFiles([selectedFile], "deep"); };
byId("file").onchange = e => {
  const files = Array.from(e.target.files);
  e.target.value = "";
  analyzeFiles(files);
};
const drop = byId("drop");
for (const event of ["dragover", "drop"]) document.addEventListener(event, e => e.preventDefault());
let dragDepth = 0;
drop.ondragenter = e => { e.preventDefault(); dragDepth++; if (!busy) drop.classList.add("over"); };
drop.ondragleave = () => { if (--dragDepth <= 0) drop.classList.remove("over"); };
drop.ondragover = e => { e.preventDefault(); e.dataTransfer.dropEffect = busy ? "none" : "copy"; };
drop.ondrop = e => { e.preventDefault(); dragDepth = 0; drop.classList.remove("over"); analyzeFiles(e.dataTransfer.files); };
byId("copy").onclick = async () => {
  try {
    await navigator.clipboard.writeText(byId("digest").textContent);
    byId("copy").title = "Скопировано";
    setTimeout(() => byId("copy").title = "Скопировать SHA-256", 1500);
  } catch { showError("Скопируйте хеш из поля SHA-256 вручную."); }
};

updateReport();
fetch("/api/engine").then(r => { if (!r.ok) throw new Error(); return r.json(); })
  .then(value => { engine = value; showHeuristic(); refreshFunctionRequests(); })
  .catch(() => { engine = {available: false}; showHeuristic(); });
