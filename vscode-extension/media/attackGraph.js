(() => {
  "use strict";
  const NS = "http://www.w3.org/2000/svg";
  let sequence = 0;

  function svg(name, attributes = {}, text = "") {
    const element = document.createElementNS(NS, name);
    for (const [key, value] of Object.entries(attributes)) element.setAttribute(key, String(value));
    if (text) element.textContent = text;
    return element;
  }

  function labelLines(label) {
    const words = String(label || "Unknown node").split(/\s+/);
    const lines = [""];
    for (const word of words) {
      if ((lines[lines.length - 1] + " " + word).trim().length > 28) {
        if (lines.length === 2) {
          lines[1] = `${lines[1].slice(0, 26).trim()}…`;
          break;
        }
        lines.push("");
      }
      lines[lines.length - 1] = (lines[lines.length - 1] + " " + word).trim();
    }
    return lines;
  }

  function render(container, graph, onSelect) {
    container.replaceChildren();
    const nodes = Array.isArray(graph && graph.nodes) ? graph.nodes.filter((node) => node && typeof node.id === "string").slice(0, 80) : [];
    const edges = Array.isArray(graph && graph.edges) ? graph.edges : [];
    if (!nodes.length) {
      const empty = document.createElement("div");
      empty.className = "graph-empty";
      const title = document.createElement("strong");
      title.textContent = "No traced attack path";
      const body = document.createElement("p");
      body.className = "muted small";
      body.textContent = graph && graph.exposure === "none"
        ? "The known vulnerable symbols were not called in the analyzed Python code."
        : "No network, CLI, or local entry point could be linked to this package with the available static evidence.";
      empty.append(title, body);
      container.appendChild(empty);
      return { destroy() {}, select() {}, reset() {}, zoomIn() {}, zoomOut() {} };
    }

    const markerId = `arrow-${++sequence}`;
    const width = 320;
    const step = 124;
    const top = 24;
    const height = top + nodes.length * step + 24;
    const viewport = document.createElement("div");
    viewport.className = "graph-viewport";
    viewport.tabIndex = 0;
    viewport.setAttribute("role", "group");
    viewport.setAttribute("aria-label", "Attack path graph. Use plus, minus, zero, or arrow keys to navigate.");
    const canvas = svg("svg", {
      viewBox: `0 0 ${width} ${height}`, width, height, class: "graph-svg",
      role: "img", "aria-label": `${nodes.length} attack path nodes`,
    });
    const defs = svg("defs");
    const marker = svg("marker", { id: markerId, viewBox: "0 0 10 10", refX: 8, refY: 5, markerWidth: 6, markerHeight: 6, orient: "auto-start-reverse" });
    marker.appendChild(svg("path", { d: "M 0 0 L 10 5 L 0 10 z", class: "graph-arrow" }));
    defs.appendChild(marker);
    canvas.appendChild(defs);
    const camera = svg("g", { class: "graph-camera", transform: "translate(0 0) scale(1)" });
    const edgeLayer = svg("g", { class: "graph-edges", "aria-hidden": "true" });
    const nodeLayer = svg("g", { class: "graph-nodes" });
    camera.append(edgeLayer, nodeLayer);
    canvas.appendChild(camera);
    viewport.appendChild(canvas);
    container.appendChild(viewport);

    const positions = new Map();
    nodes.forEach((node, index) => positions.set(node.id, { x: 35, y: top + index * step }));
    for (const edge of edges) {
      const from = positions.get(edge.source);
      const to = positions.get(edge.target);
      if (!from || !to) continue;
      const x = from.x + 125;
      const y1 = from.y + 78;
      const y2 = to.y + 4;
      const middle = (y1 + y2) / 2;
      edgeLayer.appendChild(svg("path", {
        d: `M ${x} ${y1} C ${x} ${middle}, ${x} ${middle}, ${x} ${y2}`,
        class: "graph-edge", "marker-end": `url(#${markerId})`,
      }));
    }

    let selectedId = "";
    const nodeElements = new Map();
    function select(id) {
      selectedId = id;
      for (const [nodeId, element] of nodeElements) {
        element.classList.toggle("selected", nodeId === id);
        element.setAttribute("aria-pressed", nodeId === id ? "true" : "false");
      }
      const node = nodes.find((item) => item.id === id);
      if (node && onSelect) onSelect(node);
    }
    for (const node of nodes) {
      const position = positions.get(node.id);
      const group = svg("g", {
        class: `graph-node ${node.kind || "function"}`,
        transform: `translate(${position.x} ${position.y})`, tabindex: 0,
        role: "button", "aria-pressed": "false", "data-node-id": node.id,
      });
      const title = svg("title", {}, `${node.kind || "function"}: ${node.label || node.id}`);
      group.appendChild(title);
      group.appendChild(svg("rect", { class: "node-box", width: 250, height: 78, rx: 12 }));
      group.appendChild(svg("circle", { class: "node-dot", cx: 22, cy: 22, r: 5 }));
      group.appendChild(svg("text", { class: "node-kind", x: 35, y: 26 }, String(node.kind || "function").toUpperCase()));
      labelLines(node.label).forEach((line, index) => {
        group.appendChild(svg("text", { class: "node-label", x: 16, y: 49 + index * 17 }, line));
      });
      const detail = node.file && node.line ? `${node.file}:${node.line}` : node.symbol ? `${node.module || "package"}.${node.symbol}()` : node.id;
      group.appendChild(svg("text", { class: "node-detail", x: 234, y: 71, "text-anchor": "end" }, String(detail).slice(0, 45)));
      const activate = () => select(node.id);
      group.addEventListener("click", activate);
      group.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") { event.preventDefault(); activate(); }
      });
      nodeElements.set(node.id, group);
      nodeLayer.appendChild(group);
    }

    let scale = 1;
    let panX = 0;
    let panY = 0;
    const zoomReadout = document.getElementById("graph-zoom");
    function updateCamera() {
      camera.setAttribute("transform", `translate(${panX} ${panY}) scale(${scale})`);
      if (zoomReadout) zoomReadout.textContent = `${Math.round(scale * 100)}%`;
    }
    function zoomBy(amount) { scale = Math.min(2.4, Math.max(0.6, Math.round((scale + amount) * 10) / 10)); updateCamera(); }
    function reset() { scale = 1; panX = 0; panY = 0; updateCamera(); }
    function onWheel(event) {
      if (!event.ctrlKey && !event.metaKey) return;
      event.preventDefault();
      zoomBy(event.deltaY < 0 ? 0.1 : -0.1);
    }
    function onKey(event) {
      if (event.target.closest && event.target.closest(".graph-node")) return;
      const moves = { ArrowLeft: [-16, 0], ArrowRight: [16, 0], ArrowUp: [0, -16], ArrowDown: [0, 16] };
      if (moves[event.key]) { event.preventDefault(); panX += moves[event.key][0]; panY += moves[event.key][1]; updateCamera(); }
      else if (event.key === "+" || event.key === "=") { event.preventDefault(); zoomBy(0.1); }
      else if (event.key === "-") { event.preventDefault(); zoomBy(-0.1); }
      else if (event.key === "0") { event.preventDefault(); reset(); }
    }
    let drag = null;
    function onPointerDown(event) {
      if (event.target.closest && event.target.closest(".graph-node")) return;
      drag = { x: event.clientX, y: event.clientY, panX, panY };
      viewport.setPointerCapture(event.pointerId);
      viewport.classList.add("dragging");
    }
    function onPointerMove(event) {
      if (!drag) return;
      const bounds = viewport.getBoundingClientRect();
      panX = drag.panX + (event.clientX - drag.x) * (width / Math.max(1, bounds.width));
      panY = drag.panY + (event.clientY - drag.y) * (height / Math.max(1, bounds.height));
      updateCamera();
    }
    function onPointerUp(event) {
      drag = null;
      viewport.classList.remove("dragging");
      if (viewport.hasPointerCapture(event.pointerId)) viewport.releasePointerCapture(event.pointerId);
    }
    viewport.addEventListener("wheel", onWheel, { passive: false });
    viewport.addEventListener("keydown", onKey);
    viewport.addEventListener("pointerdown", onPointerDown);
    viewport.addEventListener("pointermove", onPointerMove);
    viewport.addEventListener("pointerup", onPointerUp);
    viewport.addEventListener("pointercancel", onPointerUp);

    const sink = [...nodes].reverse().find((node) => node.kind === "sink") || nodes[nodes.length - 1];
    select(sink.id);
    return {
      select, reset,
      zoomIn: () => zoomBy(0.1),
      zoomOut: () => zoomBy(-0.1),
      destroy() {
        viewport.removeEventListener("wheel", onWheel);
        viewport.removeEventListener("keydown", onKey);
        viewport.removeEventListener("pointerdown", onPointerDown);
        viewport.removeEventListener("pointermove", onPointerMove);
        viewport.removeEventListener("pointerup", onPointerUp);
        viewport.removeEventListener("pointercancel", onPointerUp);
      },
    };
  }

  window.DevSecOpsAttackGraph = { render };
})();
