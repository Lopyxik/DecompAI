"use strict";

function renderCallGraph(parent, deep, findings) {
  const panel = byId("call-graph-template").content.firstElementChild.cloneNode(true);
  parent.append(panel);
  const get = selector => panel.querySelector(selector);
  const graph = deep.call_graph;
  const resolved = graph?.mode === "resolved";
  const callers = new Set(graph?.edges.map(edge => edge.source));
  const roots = (graph?.nodes || []).filter(node => resolved ? callers.has(node.id) : node.kind === "suspicious")
    .sort((a, b) => a.rva - b.rva);
  const message = get(".graph-message");
  if (resolved) {
    get("#graph-title").textContent = "Граф восстановленных вызовов";
    get("select").setAttribute("aria-label", "Вызывающая функция");
    get(".graph-key .suspicious").parentElement.hidden = true;
  }
  if (!roots.length) {
    for (const selector of [".graph-picker", ".graph-tools", ".graph-viewport", ".graph-inspector"]) get(selector).hidden = true;
    message.hidden = false;
    message.textContent = graph ? (resolved
      ? "Ghidra не восстановила ни одной связи вызова в доступном коде."
      : "В этом отчёте нет графа подозрительных вызовов. Повторите углублённый анализ.")
      : "Для этого отчёта граф недоступен. Повторите углублённый анализ.";
    return;
  }
  if (resolved || deep.status === "partial") {
    message.hidden = false;
    message.textContent = [deep.status === "partial" ? "Анализ завершён частично." : "",
      resolved ? "Локальных признаков в функциях не найдено. Показаны вызовы, которые Ghidra разрешила статически." : ""].filter(Boolean).join(" ");
  }

  const nodes = new Map(graph.nodes.map(node => [node.id, node]));
  const rules = new Map(findings.map(f => [f.id, f]));
  const picker = get("select");
  for (const node of roots) picker.add(new Option(node.name + " · RVA " + hex(node.rva), node.id));
  const canvas = get(".graph-canvas");
  const drawing = get(".graph-drawing");
  const viewport = get(".graph-viewport");
  const pages = get(".graph-pages");
  const inspector = get(".graph-inspector");
  const width = 900, nodeWidth = 238, nodeHeight = 58, pageSize = 5;
  let page = 0;

  function svg(tag, attrs, text) {
    const item = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [key, value] of Object.entries(attrs)) item.setAttribute(key, value);
    if (text !== undefined) item.textContent = text;
    return item;
  }
  function address(node) {
    return node.kind === "api" ? node.library : "RVA " + hex(node.rva);
  }
  function inspect(node, edge, card, line) {
    for (const item of drawing.querySelectorAll("[aria-pressed]")) item.setAttribute("aria-pressed", String(item === card));
    drawing.querySelector(".graph-edge.selected")?.classList.remove("selected");
    line?.classList.add("selected");
    inspector.replaceChildren(element("strong", node.name), element("code", address(node)));
    if (node.reason) inspector.append(element("p", node.reason));
    if (edge) {
      const direction = edge.source === edge.target ? "Рекурсивный вызов"
        : nodes.get(edge.source).name + " → " + nodes.get(edge.target).name;
      inspector.append(element("p", direction + " · RVA инструкций вызова: " + edge.sites.map(hex).join(", ")));
    }
    for (const id of node.finding_ids || []) {
      const finding = rules.get(id);
      if (!finding) continue;
      const link = element("button", finding.rule + " →", "proof-link");
      link.title = finding.description;
      link.onclick = () => jumpToFinding(id);
      inspector.append(link);
    }
    const fn = node.kind !== "api" && byId("ghidra-fn-" + node.rva);
    if (fn) {
      const link = element("button", "Открыть код функции →", "proof-link");
      link.onclick = () => {
        fn.open = true;
        fn.querySelector("summary").focus();
        fn.scrollIntoView({block: "center"});
      };
      inspector.append(link);
    }
    if ((node.kind === "suspicious" || (resolved && callers.has(node.id))) && node.id !== picker.value) {
      const link = element("button", "Показать связи функции →", "proof-link");
      link.onclick = () => { picker.value = node.id; picker.onchange(); picker.focus(); };
      inspector.append(link);
    }
  }

  function drawNode(node, x, y, edge, line) {
    const card = svg("g", {class: "graph-node " + node.kind, transform: "translate(" + x + " " + y + ")",
      role: "button", tabindex: "0", "aria-pressed": "false", "aria-label": node.name + " · " + address(node)});
    const short = text => text.length > 27 ? text.slice(0, 26) + "…" : text;
    card.append(svg("title", {}, node.name + " · " + address(node)),
      svg("rect", {width: nodeWidth, height: nodeHeight, rx: 5}),
      svg("text", {x: 12, y: 25}, short(node.name)),
      svg("text", {x: 12, y: 44, class: "node-address"}, short(address(node)) + (edge?.supports_match ? " · признак" : "")));
    card.onclick = () => inspect(node, edge, card, line);
    card.onkeydown = event => {
      if (event.key === "Enter" || event.key === " ") { event.preventDefault(); card.onclick(); }
    };
    drawing.append(card);
    return card;
  }
  function draw() {
    const root = nodes.get(picker.value);
    const incoming = [], outgoing = [];
    let recursion = null;
    for (const edge of graph.edges) {
      if (edge.source === root.id && edge.target === root.id) recursion = edge;
      else if (edge.source === root.id) outgoing.push(edge);
      else if (edge.target === root.id) incoming.push(edge);
    }
    // Show evidence APIs and other matched functions before ordinary internal callees.
    const rank = {api: 0, suspicious: 1, context: 2};
    for (const [edges, end] of [[incoming, "source"], [outgoing, "target"]]) {
      edges.sort((a, b) => Number(!!b.supports_match) - Number(!!a.supports_match)
        || rank[nodes.get(a[end]).kind] - rank[nodes.get(b[end]).kind] || a.sites[0] - b.sites[0]);
    }
    const count = Math.ceil(Math.max(incoming.length, outgoing.length) / pageSize);
    const slice = edges => edges.slice(page * pageSize, (page + 1) * pageSize);
    const left = slice(incoming), right = slice(outgoing);
    const height = 146 + 78 * (Math.max(1, left.length, right.length) - 1) + (recursion ? 28 : 0);
    const centerY = (height + 30) / 2;
    const columns = [18, (width - nodeWidth) / 2, width - nodeWidth - 18];
    canvas.setAttribute("viewBox", "0 0 " + width + " " + height);
    drawing.replaceChildren();
    const headers = ["Вызывающие · " + incoming.length, "Выбранная функция", "Цели вызовов · " + outgoing.length];
    headers.forEach((text, i) => drawing.append(svg("text", {x: columns[i], y: 24, class: "graph-column"}, text)));
    function path(d) {
      const line = svg("path", {class: "graph-edge", d, "marker-end": "url(#call-arrow)"});
      drawing.append(line);
      return line;
    }
    function side(edges, isLeft) {
      edges.forEach((edge, index) => {
        const y = centerY + (index - (edges.length - 1) / 2) * 78;
        const x1 = columns[isLeft ? 0 : 1] + nodeWidth, x2 = columns[isLeft ? 1 : 2] - 2;
        const y1 = isLeft ? y : centerY, y2 = isLeft ? centerY : y;
        const mid = (x1 + x2) / 2;
        const line = path("M " + x1 + " " + y1 + " C " + mid + " " + y1 + " " + mid + " " + y2 + " " + x2 + " " + y2);
        drawNode(nodes.get(isLeft ? edge.source : edge.target), columns[isLeft ? 0 : 2], y - nodeHeight / 2, edge, line);
      });
    }
    side(left, true);
    side(right, false);
    let loop;
    if (recursion) {
      const top = centerY - nodeHeight / 2;
      loop = path("M 486 " + top + " v -18 h -72 v 16");
    }
    const card = drawNode(root, columns[1], centerY - nodeHeight / 2, recursion, loop);
    inspect(root, recursion, card, loop);
    pages.hidden = count <= 1;
    pages.querySelector("span").textContent = "Связи · страница " + (page + 1) + " из " + count;
    get(".page-prev").disabled = page === 0;
    get(".page-next").disabled = page + 1 >= count;
  }

  picker.onchange = () => { page = 0; draw(); };
  get(".page-prev").onclick = () => { page--; draw(); };
  get(".page-next").onclick = () => { page++; draw(); };
  function zoom(factor) {
    const old = canvas.getBoundingClientRect().width;
    const size = Math.max(300, Math.min(3000, old * factor));
    const x = (viewport.scrollLeft + viewport.clientWidth / 2) / old;
    const y = (viewport.scrollTop + viewport.clientHeight / 2) / old;
    canvas.classList.remove("graph-auto");
    canvas.setAttribute("width", size);
    viewport.scrollTo(x * size - viewport.clientWidth / 2, y * size - viewport.clientHeight / 2);
  }
  get(".zoom-in").onclick = () => zoom(1.25);
  get(".zoom-out").onclick = () => zoom(0.8);
  get(".zoom-fit").onclick = () => {
    canvas.classList.remove("graph-auto");
    const box = canvas.viewBox.baseVal;
    canvas.setAttribute("width", Math.min(viewport.clientWidth, 480 * box.width / box.height));
    viewport.scrollTo(0, 0);
  };
  let drag = null;
  viewport.onpointerdown = e => {
    if (e.pointerType !== "mouse" || e.button !== 0 || e.target.closest(".graph-node")) return;
    drag = {x: e.clientX, y: e.clientY, left: viewport.scrollLeft, top: viewport.scrollTop};
    viewport.setPointerCapture(e.pointerId);
  };
  viewport.onpointermove = e => {
    if (drag) viewport.scrollTo(drag.left + drag.x - e.clientX, drag.top + drag.y - e.clientY);
  };
  viewport.onlostpointercapture = () => { drag = null; };
  canvas.classList.add("graph-auto");
  draw();
  viewport.scrollLeft = (viewport.scrollWidth - viewport.clientWidth) / 2;
}
