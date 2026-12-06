/* The attack path map (ADR 0017): one keyboard stop moved with the arrow keys, the path through a
 * node, and its details without reloading the page.
 *
 * This is the platform's own code, served from 'self' and pinned by its SHA-384 hash (R16.1, R16.6).
 * The map works without it: every node is a link that the server answers with the same details.
 * Everything here reads the drawing the server made; nothing is decided or fetched from elsewhere.
 */
(() => {
  "use strict";

  const root = document.querySelector("[data-attack-map]");
  const svg = root && root.querySelector("svg.paths-map");
  const panel = document.getElementById("details");
  if (!svg || !panel) return;

  const body = panel.querySelector("[data-details-body]");
  const empty = document.getElementById("paths-details-empty");
  const status = document.querySelector("[data-paths-status]");
  const toDetails = document.querySelector("[data-paths-to-details]");
  const zoomBar = document.querySelector("[data-paths-zoom]");
  const query = root.dataset.query || "";
  const detailsUrl = root.dataset.detailsUrl || "";
  const NONE = "Choose a node to see its priority and why.";

  // --- The graph, read from the drawing -------------------------------------------------------
  const elements = Array.from(svg.querySelectorAll("a.node"));
  const byKey = new Map();
  const columns = [[], [], [], []];
  const position = new Map();
  const parentOf = new Map();
  const childrenOf = new Map();
  const chainsOf = new Map();
  const membersOf = new Map();
  const edgesFrom = new Map();

  const push = (map, key, value) => {
    const list = map.get(key);
    if (list) list.push(value);
    else map.set(key, [value]);
  };
  const isChain = (key) => key.startsWith("c-");
  const isProblem = (key) => key.startsWith("f");

  // The page lists the nodes column by column, top to bottom.
  elements.forEach((element) => {
    const key = element.dataset.key;
    const column = columns[Number(element.dataset.layer)];
    byKey.set(key, element);
    position.set(key, column.length);
    column.push(element);
  });
  svg.querySelectorAll(".paths-edges path").forEach((edge) => {
    const from = edge.dataset.from;
    const to = edge.dataset.to;
    if (!byKey.has(from) || !byKey.has(to)) return;
    push(edgesFrom, from, edge);
    if (isChain(to)) {
      push(chainsOf, from, to);
      push(membersOf, to, from);
    } else {
      parentOf.set(to, from);
      push(childrenOf, from, to);
    }
  });

  const layerOf = (key) => Number(byKey.get(key).dataset.layer);
  const yOf = (key) => Number(byKey.get(key).dataset.y);
  const labelOf = (key) => byKey.get(key).getAttribute("aria-label");
  const linkOf = (key) => byKey.get(key).getAttribute("href");
  const neighbours = (key) => [
    ...(parentOf.has(key) ? [parentOf.get(key)] : []),
    ...(childrenOf.get(key) || []),
    ...(chainsOf.get(key) || []),
    ...(membersOf.get(key) || []),
  ];

  // The same nodes as path_of in attack_paths/graph.py: up to the host, down to the problems, then
  // the chains of those problems and the other problems of each chain, with their service and host.
  const pathOf = (key) => {
    const found = new Set();
    const up = (start) => {
      for (let current = start; current; current = parentOf.get(current)) found.add(current);
    };
    const down = (current) => {
      found.add(current);
      (childrenOf.get(current) || []).forEach(down);
    };
    if (isChain(key)) {
      found.add(key);
      (membersOf.get(key) || []).forEach(up);
      return found;
    }
    up(key);
    down(key);
    [...found].filter(isProblem).forEach((problem) => {
      (chainsOf.get(problem) || []).forEach((chain) => {
        found.add(chain);
        (membersOf.get(chain) || []).forEach(up);
      });
    });
    return found;
  };

  // --- The path that is lit: the hovered, focused or chosen node, in that order ----------------
  let lit = [];
  let hovered = "";
  let focused = "";
  let selected = "";
  const chosen = svg.querySelector("a.node.is-selected");
  if (chosen) selected = chosen.dataset.key;

  const highlight = (key) => {
    lit.forEach((element) => element.classList.remove("on-path"));
    lit = [];
    svg.classList.toggle("has-selection", Boolean(key));
    if (!key) return;
    const path = pathOf(key);
    path.forEach((current) => {
      const element = byKey.get(current);
      element.classList.add("on-path");
      lit.push(element);
      (edgesFrom.get(current) || []).forEach((edge) => {
        if (path.has(edge.dataset.to)) {
          edge.classList.add("on-path");
          lit.push(edge);
        }
      });
    });
  };
  const refresh = () => highlight(hovered || focused || selected);

  // The server lit the chosen node's path; from here on this script keeps it.
  svg.querySelectorAll(".on-path").forEach((element) => element.classList.remove("on-path"));
  refresh();

  // --- One stop in the tab order (roving tabindex, R16.2) -------------------------------------
  let stop = byKey.get(selected) || elements[0];
  elements.forEach((element) => element.setAttribute("tabindex", element === stop ? "0" : "-1"));
  const setStop = (element) => {
    if (stop === element) return;
    stop.setAttribute("tabindex", "-1");
    element.setAttribute("tabindex", "0");
    stop = element;
  };
  const go = (element) => {
    setStop(element);
    element.focus({ preventScroll: true });
    element.scrollIntoView({ block: "nearest", inline: "nearest" });
  };

  // --- The details of the chosen node ---------------------------------------------------------
  const cache = new Map();
  let pending = null;

  const show = (html) => {
    const template = document.createElement("template");
    template.innerHTML = html;
    body.replaceChildren(template.content);
  };
  const load = (key) => {
    if (pending) pending.abort();
    pending = null;
    panel.removeAttribute("aria-busy");
    if (!key) {
      body.replaceChildren(empty.content.cloneNode(true));
      return;
    }
    if (cache.has(key)) {
      show(cache.get(key));
      return;
    }
    const controller = new AbortController();
    pending = controller;
    panel.setAttribute("aria-busy", "true");
    const url =
      detailsUrl.slice(0, detailsUrl.lastIndexOf("NODE")) +
      encodeURIComponent(key) +
      "/" +
      (query ? "?" + query : "");
    fetch(url, {
      credentials: "same-origin",
      headers: { Accept: "text/html" },
      signal: controller.signal,
    })
      .then((response) => {
        // Only the details answer carries this header: a sign-in page or an error does not.
        if (!response.ok || response.redirected || response.headers.get("X-Attack-Path-Details") !== "1") {
          throw new Error("No details for " + key);
        }
        return response.text();
      })
      .then((html) => {
        cache.set(key, html);
        if (selected === key) show(html);
      })
      .catch((error) => {
        // Let the server show them instead, on a page of its own.
        if (error.name !== "AbortError") window.location.assign(linkOf(key));
      })
      .finally(() => {
        if (pending !== controller) return;
        pending = null;
        panel.removeAttribute("aria-busy");
      });
  };

  // Reloading the page, or sharing its address, shows the same node.
  const remember = (key) => {
    const url = new URL(window.location.href);
    if (key) url.searchParams.set("node", key);
    else url.searchParams.delete("node");
    url.hash = "";
    window.history.replaceState(window.history.state, "", url.href);
  };

  const select = (key) => {
    if (selected) {
      const before = byKey.get(selected);
      before.classList.remove("is-selected");
      before.removeAttribute("aria-current");
    }
    selected = key;
    if (key) {
      const element = byKey.get(key);
      element.classList.add("is-selected");
      element.setAttribute("aria-current", "true");
    }
    status.textContent = key ? "Chosen: " + labelOf(key) + "." : NONE;
    if (toDetails) toDetails.hidden = !key;
    refresh();
    remember(key);
    load(key);
  };

  // --- Moving with the keyboard ---------------------------------------------------------------
  const within = (key, step) => {
    const column = columns[layerOf(key)];
    return column[Math.min(column.length - 1, Math.max(0, position.get(key) + step))];
  };
  const nearest = (column, y) =>
    column.reduce((best, element) =>
      Math.abs(Number(element.dataset.y) - y) < Math.abs(Number(best.dataset.y) - y) ? element : best
    );
  // The next column left or right: a node linked to this one, the closest first; when none is
  // linked, the node at the closest height.
  const across = (key, direction) => {
    const layer = layerOf(key);
    const y = yOf(key);
    const linked = neighbours(key).filter((other) => Math.sign(layerOf(other) - layer) === direction);
    if (linked.length) {
      linked.sort(
        (a, b) =>
          Math.abs(layerOf(a) - layer) - Math.abs(layerOf(b) - layer) ||
          Math.abs(yOf(a) - y) - Math.abs(yOf(b) - y)
      );
      return byKey.get(linked[0]);
    }
    for (let next = layer + direction; next >= 0 && next < columns.length; next += direction) {
      if (columns[next].length) return nearest(columns[next], y);
    }
    return null;
  };

  svg.addEventListener("keydown", (event) => {
    const element = event.target.closest("a.node");
    if (!element || event.altKey || event.ctrlKey || event.metaKey) return;
    const key = element.dataset.key;
    const column = columns[layerOf(key)];
    let next = null;
    switch (event.key) {
      case "ArrowDown":
        next = within(key, 1);
        break;
      case "ArrowUp":
        next = within(key, -1);
        break;
      case "PageDown":
        next = within(key, 10);
        break;
      case "PageUp":
        next = within(key, -10);
        break;
      case "Home":
        next = column[0];
        break;
      case "End":
        next = column[column.length - 1];
        break;
      case "ArrowRight":
        next = across(key, 1);
        break;
      case "ArrowLeft":
        next = across(key, -1);
        break;
      case "Enter":
      case " ":
        event.preventDefault();
        select(key);
        return;
      case "Escape":
        if (!selected) return;
        event.preventDefault();
        select("");
        return;
      case "+":
      case "=":
        event.preventDefault();
        zoomBy(1);
        return;
      case "-":
        event.preventDefault();
        zoomBy(-1);
        return;
      default:
        return;
    }
    event.preventDefault();
    if (next) go(next);
  });

  // --- Pointer --------------------------------------------------------------------------------
  const plainClick = (event) =>
    event.button === 0 && !event.altKey && !event.ctrlKey && !event.metaKey && !event.shiftKey;

  svg.addEventListener("click", (event) => {
    const element = event.target.closest("a.node");
    if (!element || !plainClick(event)) return;
    event.preventDefault();
    setStop(element);
    element.focus({ preventScroll: true });
    select(element.dataset.key);
  });
  // A node named in the details is chosen on the map too.
  panel.addEventListener("click", (event) => {
    const link = event.target.closest("a[data-node]");
    const element = link && byKey.get(link.dataset.node);
    if (!element || !plainClick(event)) return;
    event.preventDefault();
    go(element);
    select(element.dataset.key);
  });

  svg.addEventListener("focusin", (event) => {
    const element = event.target.closest("a.node");
    if (!element) return;
    focused = element.dataset.key;
    setStop(element);
    refresh();
  });
  svg.addEventListener("focusout", (event) => {
    if (svg.contains(event.relatedTarget)) return;
    focused = "";
    refresh();
  });
  svg.addEventListener("mouseover", (event) => {
    const element = event.target.closest("a.node");
    const key = element ? element.dataset.key : "";
    if (key === hovered) return;
    hovered = key;
    refresh();
  });
  svg.addEventListener("mouseleave", () => {
    hovered = "";
    refresh();
  });

  // --- Zoom -----------------------------------------------------------------------------------
  const scales = [0.5, 0.67, 0.8, 1, 1.25, 1.5];
  const width = Number(svg.getAttribute("width"));
  const height = Number(svg.getAttribute("height"));
  const level = zoomBar && zoomBar.querySelector("[data-zoom-level]");
  let zoom = scales.indexOf(1);

  // Keep the node in use in the middle of the map, scrolling the map only.
  function centre(element) {
    const box = element.getBoundingClientRect();
    const frame = root.getBoundingClientRect();
    root.scrollTop += box.top - frame.top - (frame.height - box.height) / 2;
    root.scrollLeft += box.left - frame.left - (frame.width - box.width) / 2;
  }
  function zoomBy(step) {
    const next = step === 0 ? scales.indexOf(1) : Math.min(scales.length - 1, Math.max(0, zoom + step));
    if (next === zoom) return;
    zoom = next;
    const scale = scales[zoom];
    svg.setAttribute("width", String(Math.round(width * scale)));
    svg.setAttribute("height", String(Math.round(height * scale)));
    root.style.setProperty("--map-scale", String(scale));
    if (level) level.textContent = Math.round(scale * 100) + "%";
    const anchor = byKey.get(focused || selected);
    if (anchor) centre(anchor);
  }
  // A page opened on a chosen node (a shared address, a reload) shows that node.
  if (selected) {
    root.scrollIntoView({ block: "nearest" });
    centre(byKey.get(selected));
  }

  if (zoomBar) {
    zoomBar.hidden = false;
    zoomBar.addEventListener("click", (event) => {
      const button = event.target.closest("button[data-zoom]");
      const step = button && { out: -1, in: 1, reset: 0 }[button.dataset.zoom];
      if (step !== undefined && step !== null) zoomBy(step);
    });
  }
})();
