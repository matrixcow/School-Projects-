/*
 * Intelligence Report Analysis - interactive views.
 *
 * Data comes from window.INTEL_DATA, written by run_pipeline.py into
 * data/intel_data.js. Every view reads one shared "selection" (a person,
 * storyline, threat category, state / country, organisation, address, time span or
 * report). Selecting something in any view updates all of them, so the
 * analyst can move between the three questions without losing context:
 *
 *   1. Who?          network graph, suspect table, person profile
 *   2. What?         threat categories, storylines, targets, intercepts
 *   3. When / where? timeline, map, planned-event table
 *   Reports          searchable report list and a reader that highlights
 *                    names, threat terms and code words
 *   Data quality     what the pipeline could not decide, changed or suggests
 */
(function () {
  "use strict";

  // ------------------------------------------------------------------ //
  // Data and lookup tables
  // ------------------------------------------------------------------ //
  const DATA = window.INTEL_DATA;
  const CATEGORY_LABELS = DATA.meta.category_labels;

  const reportById = new Map(DATA.reports.map((report) => [report.id, report]));
  const personById = new Map(DATA.persons.map((person) => [person.entity_id, person]));
  const personIdByName = new Map(DATA.persons.map((person) => [person.name, person.entity_id]));
  const threadById = new Map(DATA.threads.map((thread) => [thread.thread_id, thread]));
  const regionByKey = new Map(DATA.regions.map((region) => [region.key, region]));
  const orgById = new Map(DATA.organizations.map((org) => [org.entity_id, org]));
  const graphNodeById = new Map(DATA.graph.nodes.map((node) => [node.id, node]));

  /** Score rank (1 = highest) for each person, used by the suspect table. */
  const rankOfPerson = new Map(DATA.persons.map((person, index) => [person.entity_id, index + 1]));

  /** Convert an ISO partial date ('2004', '2004-12', '2004-12-19') to a Date. */
  function parsePartialDate(text) {
    if (!text) return null;
    const [year, month, day] = text.split("-").map(Number);
    if (!month) return new Date(year, 6, 1);       // year only: mid-year
    if (!day) return new Date(year, month - 1, 15); // month only: mid-month
    return new Date(year, month - 1, day);
  }

  const EVENTS = DATA.events.map((event, index) => ({
    ...event,
    index,
    start: parsePartialDate(event.date),
    end: parsePartialDate(event.end_date),
    personIds: event.persons.map((name) => personIdByName.get(name)).filter(Boolean),
  }));

  // ------------------------------------------------------------------ //
  // Visual constants
  // ------------------------------------------------------------------ //
  const TIER_COLORS = { high: "#a50f15", medium: "#e08214", low: "#9e9e9e" };
  const STATUS_COLORS = { planned: "#a50f15", occurred: "#23619a", background: "#8a8a8a" };
  const THREAT_GROUP_COLOR = "#5b2a86";
  const ORG_COLOR = "#6a8caf";
  const ADDRESS_COLOR = "#2b8a3e";
  const COMPONENT_LABELS = {
    threat_exposure: "Threat language",
    planned_involvement: "Planned events",
    centrality: "Network broker",
    report_count: "Reports",
    alias_count: "Aliases",
    threat_group_links: "Group links",
  };
  const COMPONENT_COLORS = d3.scaleOrdinal(Object.keys(COMPONENT_LABELS), d3.schemeTableau10);
  const TIME_RANGES = { reports: [new Date(2003, 0, 1), new Date(2005, 0, 31)] };
  const MAP_REGIONS = {
    world: [[-170, -58], [180, 78]],
    northAmerica: [[-125, 15], [-60, 55]],
    caribbean: [[-90, 8], [-60, 30]],
    europe: [[-15, 25], [45, 60]],
    southAsia: [[30, 15], [80, 45]],
  };

  // ------------------------------------------------------------------ //
  // Shared state
  // ------------------------------------------------------------------ //
  const state = {
    selection: null,              // see makeSelection()
    activeView: "who",
    suspectSort: { key: "rank", direction: "ascending" },
    statuses: new Set(["planned", "occurred"]),
    timeRange: "reports",
    search: "",
    openReportId: null,
    showAllSuspects: false,
  };

  const SUSPECT_PREVIEW_ROWS = 25;

  // ------------------------------------------------------------------ //
  // Small helpers
  // ------------------------------------------------------------------ //
  const tooltip = d3.select("#tooltip");

  function showTooltip(event, html) {
    tooltip.html(html).attr("hidden", null);
    const box = tooltip.node().getBoundingClientRect();
    const x = Math.min(event.clientX + 14, window.innerWidth - box.width - 8);
    const y = Math.min(event.clientY + 14, window.innerHeight - box.height - 8);
    tooltip.style("left", `${x}px`).style("top", `${y}px`);
  }

  function hideTooltip() {
    tooltip.attr("hidden", true);
  }

  /** Escape text before putting it inside tooltip HTML. */
  function escapeHtml(text) {
    return String(text ?? "").replace(/[&<>"']/g, (ch) => (
      { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]
    ));
  }

  /** Make an SVG element behave like a button for keyboard users. */
  function makeKeyboardSelectable(selection, onSelect) {
    selection
      .attr("tabindex", 0)
      .attr("role", "button")
      .on("click", (event, datum) => onSelect(datum))
      .on("keydown", (event, datum) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          onSelect(datum);
        }
      });
  }

  /** A <button class="cell-button"> that runs onClick. */
  function cellButton(parent, text, onClick, title) {
    return parent.append("button")
      .attr("type", "button")
      .attr("class", "cell-button")
      .attr("title", title || null)
      .text(text)
      .on("click", onClick);
  }

  /** Fill a table header row; sortable columns get a button. */
  function renderTableHead(table, columns, sortState, onSort) {
    const row = table.select("thead").selectAll("tr").data([null]).join("tr");
    row.selectAll("th")
      .data(columns)
      .join("th")
      .attr("scope", "col")
      .attr("aria-sort", (column) => (sortState && column.sortKey === sortState.key ? sortState.direction : null))
      .each(function (column) {
        const cell = d3.select(this).text(null);
        if (column.sortKey && onSort) {
          cell.append("button").attr("type", "button").text(column.label)
            .on("click", () => onSort(column.sortKey));
        } else {
          cell.text(column.label);
        }
      });
  }

  /** Show a single explanatory row when a filtered table has no rows. */
  function renderEmptyRow(table, columnCount, isEmpty) {
    table.select("tbody").selectAll("tr.empty-row").remove();
    if (isEmpty) {
      table.select("tbody").append("tr").attr("class", "empty-row")
        .append("td").attr("colspan", columnCount).text("None in the current selection.");
    }
  }

  /** 'in_custody' -> 'in custody'. */
  function statusLabel(status) {
    return status.replace(/_/g, " ");
  }

  function personName(id) {
    return personById.get(id)?.name ?? id;
  }

  // ------------------------------------------------------------------ //
  // Selection
  // ------------------------------------------------------------------ //
  /**
   * Build a selection object: { type, id, label, reports:Set, persons:Set }.
   * 'reports' are the report IDs the selection stands for; every view
   * filters or highlights on them.
   */
  function makeSelection(type, id) {
    let reports = new Set();
    let persons = new Set();
    let label = "";

    if (type === "person") {
      const person = personById.get(id);
      reports = new Set(person.report_ids);
      persons = new Set([id]);
      label = `Person: ${person.name}`;
    } else if (type === "thread") {
      const thread = threadById.get(id);
      reports = new Set(thread.report_ids);
      persons = new Set(thread.person_ids);
      label = `Storyline ${id}: ${thread.title}`;
    } else if (type === "category") {
      reports = new Set(DATA.reports.filter((r) => r.threat.categories[id]).map((r) => r.id));
      label = `Threat category: ${CATEGORY_LABELS[id]}`;
    } else if (type === "region") {
      const region = regionByKey.get(id);
      reports = new Set(region.report_ids);
      label = `${region.layer === "state" ? "State" : "Country"}: ${region.name}`;
    } else if (type === "organization") {
      const org = orgById.get(id);
      reports = new Set(org.report_ids);
      label = `Organisation: ${org.name}`;
    } else if (type === "address") {
      const node = graphNodeById.get(id);
      reports = new Set(node.reports);
      label = `Address: ${node.label}`;
    } else if (type === "dateRange") {
      const [from, to] = id;
      const inRange = visibleEvents().filter((event) => event.start >= from && event.start <= to);
      reports = new Set(inRange.map((event) => event.report_id));
      inRange.forEach((event) => event.personIds.forEach((pid) => persons.add(pid)));
      label = `Time span: ${d3.timeFormat("%d %b %Y")(from)} to ${d3.timeFormat("%d %b %Y")(to)}`;
    } else if (type === "report") {
      reports = new Set([id]);
      label = `Report: ${id}`;
    }

    // Persons for selections defined by reports: everyone named in them.
    if (persons.size === 0) {
      reports.forEach((rid) => reportById.get(rid).persons.forEach((pid) => persons.add(pid)));
    }
    return { type, id, label, reports, persons };
  }

  function select(type, id) {
    if (type !== "dateRange") timelineView.clearBrush();
    state.selection = makeSelection(type, id);
    updateAll();
  }

  function clearSelection() {
    state.selection = null;
    timelineView.clearBrush();
    updateAll();
  }

  function isReportSelected(reportId) {
    return !state.selection || state.selection.reports.has(reportId);
  }

  function renderSelectionPanel() {
    const panel = d3.select("#connection-panel");
    const selection = state.selection;
    if (!selection) {
      panel.attr("hidden", true);
      return;
    }
    const threads = new Set([...selection.reports].map((rid) => reportById.get(rid).thread_id));
    panel.attr("hidden", null);
    const people = selection.type === "person" ? "" : `, ${selection.persons.size} person(s)`;
    d3.select("#connection-summary").text(
      `${selection.label} - ${selection.reports.size} report(s)${people}, ${threads.size} storyline(s)`
    );
  }

  // ------------------------------------------------------------------ //
  // Tabs
  // ------------------------------------------------------------------ //
  const VIEW_IDS = ["who", "what", "when", "reports", "quality"];

  function showView(viewId, moveFocus) {
    state.activeView = viewId;
    VIEW_IDS.forEach((id) => {
      const active = id === viewId;
      d3.select(`#tab-${id}`).attr("aria-selected", active).attr("tabindex", active ? null : -1);
      d3.select(`#view-${id}`).attr("hidden", active ? null : true);
    });
    if (moveFocus) document.getElementById(`tab-${viewId}`).focus();
  }

  function initTabs() {
    VIEW_IDS.forEach((id, index) => {
      d3.select(`#tab-${id}`)
        .on("click", () => showView(id))
        .on("keydown", (event) => {
          const step = event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0;
          if (step) {
            event.preventDefault();
            showView(VIEW_IDS[(index + step + VIEW_IDS.length) % VIEW_IDS.length], true);
          }
        });
    });
    d3.selectAll("[data-goto]").on("click", function () {
      showView(this.dataset.goto);
      document.getElementById(`view-${this.dataset.goto}`).scrollIntoView({ behavior: "smooth" });
    });
    d3.select("#clear-connection").on("click", clearSelection);
  }

  // ================================================================== //
  // VIEW 1: WHO
  // ================================================================== //

  /** Force-directed network of people, organisations and shared addresses. */
  const networkView = (() => {
    const width = 1050;
    const height = 620;
    const svg = d3.select("#network-chart").attr("viewBox", [0, 0, width, height]);
    const zoomLayer = svg.append("g");
    const linkLayer = zoomLayer.append("g").attr("stroke", "#999");
    const nodeLayer = zoomLayer.append("g");
    const labelLayer = zoomLayer.append("g");
    let simulation = null;
    let nodeSelection = null;
    let linkSelection = null;
    let labelSelection = null;
    let neighbors = new Map();

    svg.call(d3.zoom().scaleExtent([0.3, 5]).on("zoom", (event) => zoomLayer.attr("transform", event.transform)));

    /** Build node and link data for the current filter options. */
    function buildGraph() {
      const showOrgs = document.getElementById("show-orgs").checked;
      const showAddresses = document.getElementById("show-addresses").checked;
      const minScore = Number(document.getElementById("min-score").value);
      const selectedPerson = state.selection?.type === "person" ? state.selection.id : null;

      const keep = new Set();
      DATA.graph.nodes.forEach((node) => {
        if (node.kind === "person") {
          const person = personById.get(node.id);
          if (person && (person.score >= minScore || node.id === selectedPerson)) keep.add(node.id);
        } else if (node.kind === "organization" && showOrgs) {
          keep.add(node.id);
        } else if (node.kind === "address" && showAddresses) {
          keep.add(node.id);
        }
      });
      const links = DATA.graph.links
        .filter((link) => keep.has(link.source) && keep.has(link.target))
        .map((link) => ({ ...link }));
      const connected = new Set(links.flatMap((link) => [link.source, link.target]));
      // Drop non-person nodes left without links (e.g. organisations of filtered-out people).
      const nodes = DATA.graph.nodes
        .filter((node) => keep.has(node.id) && (node.kind === "person" || connected.has(node.id)))
        .map((node) => ({ ...node, person: personById.get(node.id) }));
      return { nodes, links };
    }

    function nodeRadius(node) {
      if (node.kind === "person") return 4 + Math.sqrt(node.person?.score || 0) * 1.4;
      return node.kind === "organization" ? 6 : 5;
    }

    function nodeColor(node) {
      if (node.kind === "person") return node.person?.status === "witness" ? "#d0d0d0" : TIER_COLORS[node.person?.tier];
      if (node.kind === "organization") return node.threat_group ? THREAT_GROUP_COLOR : ORG_COLOR;
      return ADDRESS_COLOR;
    }

    function nodeShape(node) {
      if (node.kind === "organization") return d3.symbolSquare;
      if (node.kind === "address") return d3.symbolDiamond;
      return d3.symbolCircle;
    }

    function selectNode(node) {
      if (node.kind === "person") select("person", node.id);
      else if (node.kind === "organization") select("organization", node.id);
      else select("address", node.id);
    }

    function tooltipFor(node) {
      if (node.kind === "person") {
        const person = node.person;
        const aliases = person.aliases.length ? `<br>Also: ${escapeHtml(person.aliases.join(", "))}` : "";
        return `<strong>${escapeHtml(person.name)}</strong> (score ${person.score}, ${person.tier})${aliases}` +
          `<br>${person.report_ids.length} report(s) - status: ${statusLabel(person.status)}`;
      }
      const reports = node.kind === "organization" ? orgById.get(node.id)?.report_ids : node.reports;
      return `<strong>${escapeHtml(node.label)}</strong><br>${node.kind}` +
        `${node.org_type ? ` (${escapeHtml(node.org_type)})` : ""}<br>${(reports || []).length} report(s)`;
    }

    function render() {
      const { nodes, links } = buildGraph();
      neighbors = new Map(nodes.map((node) => [node.id, new Set([node.id])]));
      links.forEach((link) => {
        neighbors.get(link.source).add(link.target);
        neighbors.get(link.target).add(link.source);
      });

      if (simulation) simulation.stop();
      simulation = d3.forceSimulation(nodes)
        .force("link", d3.forceLink(links).id((node) => node.id).distance(45).strength(0.5))
        .force("charge", d3.forceManyBody().strength(-70))
        .force("collide", d3.forceCollide().radius((node) => nodeRadius(node) + 3))
        .force("x", d3.forceX(width / 2).strength(0.05))
        .force("y", d3.forceY(height / 2).strength(0.07));

      linkSelection = linkLayer.selectAll("line")
        .data(links, (link) => `${link.source.id}-${link.target.id}`)
        .join("line")
        .attr("stroke-width", (link) => Math.min(1 + Math.sqrt(link.weight), 4))
        .attr("stroke-opacity", 0.5);

      nodeSelection = nodeLayer.selectAll("path")
        .data(nodes, (node) => node.id)
        .join("path")
        .attr("d", (node) => d3.symbol(nodeShape(node), Math.PI * nodeRadius(node) ** 2)())
        .attr("fill", nodeColor)
        .attr("stroke", "#fff")
        .attr("stroke-width", 1.2)
        .attr("aria-label", (node) => node.label)
        .on("mousemove", (event, node) => showTooltip(event, tooltipFor(node)))
        .on("mouseleave", hideTooltip)
        .call(d3.drag()
          .on("start", (event, node) => {
            if (!event.active) simulation.alphaTarget(0.2).restart();
            node.fx = node.x;
            node.fy = node.y;
          })
          .on("drag", (event, node) => {
            node.fx = event.x;
            node.fy = event.y;
          })
          .on("end", (event, node) => {
            if (!event.active) simulation.alphaTarget(0);
            node.fx = null;
            node.fy = null;
          }));
      makeKeyboardSelectable(nodeSelection, selectNode);

      labelSelection = labelLayer.selectAll("text")
        .data(nodes.filter((node) => node.kind === "person"), (node) => node.id)
        .join("text")
        .attr("class", "node-label")
        .attr("dy", (node) => -nodeRadius(node) - 3)
        .attr("text-anchor", "middle")
        .text((node) => node.label);

      simulation.on("tick", () => {
        linkSelection
          .attr("x1", (link) => link.source.x).attr("y1", (link) => link.source.y)
          .attr("x2", (link) => link.target.x).attr("y2", (link) => link.target.y);
        nodeSelection.attr("transform", (node) => `translate(${node.x},${node.y})`);
        labelSelection.attr("x", (node) => node.x).attr("y", (node) => node.y);
      });
      highlight();
    }

    /** Dim everything outside the current selection. */
    function highlight() {
      if (!nodeSelection) return;
      const selection = state.selection;
      let active = null;
      if (selection?.type === "person" && neighbors.has(selection.id)) {
        active = neighbors.get(selection.id);                  // ego network
      } else if (selection) {
        active = new Set();
        nodeSelection.each((node) => {
          const reports = node.kind === "person" ? node.person.report_ids
            : node.kind === "organization" ? orgById.get(node.id)?.report_ids || []
              : node.reports;
          if (reports.some((rid) => selection.reports.has(rid))) active.add(node.id);
        });
      }
      const isActive = (id) => !active || active.has(id);
      nodeSelection.classed("is-dimmed", (node) => !isActive(node.id))
        .attr("stroke", (node) => (selection && (node.id === selection.id) ? "#111" : "#fff"))
        .attr("stroke-width", (node) => (selection && (node.id === selection.id) ? 3 : 1.2));
      linkSelection.classed("is-dimmed", (link) => !(isActive(link.source.id) && isActive(link.target.id)));
      // Labels: top suspects always; everyone in the active set when something is selected.
      labelSelection.attr("display", (node) => {
        if (active) return active.has(node.id) ? null : "none";
        return node.person?.tier === "high" ? null : "none";
      });
    }

    function renderLegend() {
      const items = [
        ["High-score suspect", TIER_COLORS.high, "50%"],
        ["Medium", TIER_COLORS.medium, "50%"],
        ["Low", TIER_COLORS.low, "50%"],
        ["Witness / bystander", "#d0d0d0", "50%"],
        ["Threat group", THREAT_GROUP_COLOR, "0"],
        ["Other organisation", ORG_COLOR, "0"],
        ["Shared address", ADDRESS_COLOR, "0"],
      ];
      const legend = d3.select("#network-legend");
      legend.selectAll("span.legend-item").data(items).join("span").attr("class", "legend-item")
        .html(([label, color, radius]) =>
          `<span class="legend-swatch" style="background:${color};border-radius:${radius}"></span>${label}`);
      legend.selectAll("span.legend-hint").data([null]).join("span").attr("class", "legend-hint")
        .text("Size = suspect score. Drag to move nodes, scroll to zoom, select a node to focus on it.");
    }

    function init() {
      d3.selectAll("#show-orgs, #show-addresses").on("change", render);
      d3.select("#min-score").on("input", function () {
        d3.select("#min-score-value").text(this.value);
        render();
      });
      renderLegend();
      render();
    }

    return { init, render, highlight };
  })();

  /** Sortable suspect table. */
  function renderSuspectTable() {
    const table = d3.select("#suspect-table");
    const columns = [
      { label: "Rank", sortKey: "rank" },
      { label: "Name", sortKey: "name" },
      { label: "Also known as" },
      { label: "Score", sortKey: "score" },
      { label: "Status", sortKey: "status" },
      { label: "Reports", sortKey: "reports" },
      { label: "Storylines", sortKey: "threads" },
    ];
    renderTableHead(table, columns, state.suspectSort, (key) => {
      const same = state.suspectSort.key === key;
      const firstDirection = key === "rank" || key === "name" ? "ascending" : "descending";
      const flipped = state.suspectSort.direction === "ascending" ? "descending" : "ascending";
      state.suspectSort = { key, direction: same ? flipped : firstDirection };
      renderSuspectTable();
    });

    const selection = state.selection;
    let rows = DATA.persons;
    if (selection && selection.type !== "person") {
      rows = rows.filter((person) => selection.persons.has(person.entity_id));
    }
    const sortValue = {
      rank: (p) => rankOfPerson.get(p.entity_id),
      score: (p) => p.score,
      name: (p) => p.name,
      status: (p) => p.status,
      reports: (p) => p.report_ids.length,
      threads: (p) => p.threads.length,
    }[state.suspectSort.key];
    const order = state.suspectSort.direction === "ascending" ? d3.ascending : d3.descending;
    rows = [...rows].sort((a, b) => order(sortValue(a), sortValue(b)));
    const totalRows = rows.length;
    if (!state.showAllSuspects) {
      // Keep the selected person visible even when the list is shortened.
      const selectedRow = rows.find((p) => selection?.type === "person" && p.entity_id === selection.id);
      rows = rows.slice(0, SUSPECT_PREVIEW_ROWS);
      if (selectedRow && !rows.includes(selectedRow)) rows.push(selectedRow);
    }

    table.select("caption").text(selection && selection.type !== "person"
      ? `People in the current selection (${totalRows} of ${DATA.persons.length})`
      : "Suspects ranked by score (select a column heading to sort)");
    d3.select("#toggle-suspects")
      .attr("hidden", totalRows > SUSPECT_PREVIEW_ROWS ? null : true)
      .text(state.showAllSuspects ? `Show top ${SUSPECT_PREVIEW_ROWS} only` : `Show all ${totalRows} people`);

    const maxScore = d3.max(DATA.persons, (p) => p.score);
    table.select("tbody").selectAll("tr:not(.empty-row)")
      .data(rows, (person) => person.entity_id)
      .join("tr").order()
      .classed("is-connected", (person) => selection?.type === "person" && selection.id === person.entity_id)
      .each(function (person) {
        const row = d3.select(this).html("");
        row.append("td").text(rankOfPerson.get(person.entity_id));
        cellButton(row.append("td"), person.name, () => select("person", person.entity_id),
          "Focus every view on this person");
        row.append("td").text(person.aliases.join(", "));
        const scoreCell = row.append("td").text(person.score);
        const bar = scoreCell.append("div").attr("class", "score-bar");
        Object.entries(person.components).forEach(([key, points]) => {
          if (points > 0) {
            bar.append("span")
              .style("width", `${(points / maxScore) * 100}%`)
              .style("background", COMPONENT_COLORS(key))
              .attr("title", `${COMPONENT_LABELS[key]}: ${points} points`);
          }
        });
        row.append("td").append("span").attr("class", "status-pill").text(statusLabel(person.status));
        row.append("td").text(person.report_ids.length);
        const threadCell = row.append("td");
        person.threads.forEach((tid) => {
          cellButton(threadCell, tid, () => select("thread", tid), threadById.get(tid).title);
        });
      });
    renderEmptyRow(table, 7, rows.length === 0);
  }

  /** Profile card for the selected person. */
  function renderPersonDetail() {
    const card = d3.select("#person-detail");
    const selection = state.selection;
    if (selection?.type !== "person") {
      card.attr("hidden", true);
      return;
    }
    const person = personById.get(selection.id);
    card.attr("hidden", null).html("");
    card.append("h3").text(`${person.name} - score ${person.score} (${person.tier}), rank ${rankOfPerson.get(person.entity_id)}`);
    card.append("div").attr("class", "detail-meta")
      .text(`Status: ${statusLabel(person.status)}${person.status_evidence ? ` (${person.status_evidence})` : ""}`);
    if (person.notes.length) card.append("div").attr("class", "detail-meta").text(person.notes.join(" "));

    if (person.aliases.length) {
      card.append("strong").text("Other names and why they were merged");
      const list = card.append("ul");
      person.alias_links.forEach((link) => {
        list.append("li").text(`${link.name_a} = ${link.name_b} (${link.method}, ${link.confidence})` +
          `${link.report_id ? ` [${link.report_id}]` : ""}: ${link.evidence}`);
      });
    }

    card.append("strong").text("Score breakdown");
    const breakdown = card.append("ul");
    Object.entries(person.components).forEach(([key, points]) => {
      breakdown.append("li").text(`${COMPONENT_LABELS[key]}: ${points} points (raw value ${person.features[key]})`);
    });

    if (person.key_sentences.length) {
      card.append("strong").text("Most threatening sentences naming this person");
      const list = card.append("ul");
      person.key_sentences.forEach((item) => {
        const entry = list.append("li");
        entry.append("button").attr("type", "button").attr("class", "data-reference")
          .text(item.report_id).on("click", () => openReport(item.report_id));
        entry.append("span").text(` ${item.sentence}`);
      });
    }

    card.append("strong").text("Reports");
    const reportLine = card.append("p");
    person.report_ids.forEach((rid) => {
      reportLine.append("button").attr("type", "button").attr("class", "data-reference")
        .text(rid).on("click", () => openReport(rid));
      reportLine.append("span").text(" ");
    });
  }

  // ================================================================== //
  // VIEW 2: WHAT
  // ================================================================== //

  /** Horizontal bar chart of threat points per category. */
  function renderCategoryChart() {
    const categories = Object.keys(CATEGORY_LABELS);
    const totals = categories.map((key) => ({
      key,
      all: d3.sum(DATA.reports, (r) => r.threat.categories[key] || 0),
      selected: d3.sum(DATA.reports.filter((r) => isReportSelected(r.id)), (r) => r.threat.categories[key] || 0),
    })).sort((a, b) => b.all - a.all);

    const width = 1050;
    const barHeight = 26;
    const margin = { top: 8, right: 60, bottom: 24, left: 290 };
    const height = margin.top + margin.bottom + barHeight * totals.length;
    const svg = d3.select("#category-chart").attr("viewBox", [0, 0, width, height]);
    const x = d3.scaleLinear().domain([0, d3.max(totals, (d) => d.all)]).nice()
      .range([margin.left, width - margin.right]);
    const y = d3.scaleBand().domain(totals.map((d) => d.key)).range([margin.top, height - margin.bottom]).padding(0.2);

    svg.selectAll("g.axis").data([null]).join("g").attr("class", "axis")
      .attr("transform", `translate(0,${height - margin.bottom})`).call(d3.axisBottom(x).ticks(8));

    const rows = svg.selectAll("g.bar-row").data(totals, (d) => d.key).join((enter) => {
      const group = enter.append("g").attr("class", "bar-row");
      group.append("rect").attr("class", "bar-all");
      group.append("rect").attr("class", "bar-selected");
      group.append("text").attr("class", "bar-label name");
      group.append("text").attr("class", "bar-label value");
      return group;
    });
    rows.select(".bar-all")
      .attr("x", x(0)).attr("y", (d) => y(d.key)).attr("height", y.bandwidth())
      .attr("width", (d) => x(d.all) - x(0)).attr("fill", "#d6d6d6");
    rows.select(".bar-selected")
      .attr("x", x(0)).attr("y", (d) => y(d.key)).attr("height", y.bandwidth())
      .attr("width", (d) => x(d.selected) - x(0))
      .attr("fill", (d) => (state.selection?.type === "category" && state.selection.id === d.key ? "#b17800" : "#a50f15"));
    rows.select(".name").attr("x", margin.left - 8).attr("y", (d) => y(d.key) + y.bandwidth() / 2)
      .attr("dy", "0.35em").attr("text-anchor", "end").text((d) => CATEGORY_LABELS[d.key]);
    rows.select(".value").attr("x", (d) => x(d.all) + 6).attr("y", (d) => y(d.key) + y.bandwidth() / 2)
      .attr("dy", "0.35em").text((d) => (state.selection ? `${d.selected} / ${d.all}` : d.all));
    rows.style("cursor", "pointer")
      .attr("aria-label", (d) => `${CATEGORY_LABELS[d.key]}: ${d.all} points`)
      .on("mousemove", (event, d) => showTooltip(event,
        `<strong>${escapeHtml(CATEGORY_LABELS[d.key])}</strong><br>${d.all} points in all reports` +
        (state.selection ? `<br>${d.selected} in the current selection` : "")))
      .on("mouseleave", hideTooltip);
    makeKeyboardSelectable(rows, (d) => select("category", d.key));
  }

  /** Storyline table. */
  function renderThreadTable() {
    const table = d3.select("#thread-table");
    renderTableHead(table, [
      { label: "ID" }, { label: "Storyline (main people - main threat)" }, { label: "Period" },
      { label: "Reports" }, { label: "Main places" }, { label: "Threat points" },
    ]);
    const selection = state.selection;
    const rows = DATA.threads.filter((thread) =>
      !selection || selection.type === "thread" || thread.report_ids.some((rid) => selection.reports.has(rid)));
    const maxThreat = d3.max(DATA.threads, (t) => t.threat_score);
    table.select("tbody").selectAll("tr:not(.empty-row)").data(rows, (t) => t.thread_id).join("tr").order()
      .classed("is-connected", (t) => selection?.type === "thread" && selection.id === t.thread_id)
      .each(function (thread) {
        const row = d3.select(this).html("");
        cellButton(row.append("td"), thread.thread_id, () => select("thread", thread.thread_id),
          "Focus every view on this storyline");
        row.append("td").text(thread.title);
        row.append("td").text(`${thread.start ?? "?"} to ${thread.end ?? "?"}`);
        row.append("td").text(thread.report_ids.length);
        row.append("td").text(thread.places.slice(0, 5).join(", "));
        const cell = row.append("td").text(thread.threat_score);
        cell.append("div").attr("class", "score-bar").append("span")
          .style("width", `${(thread.threat_score / maxThreat) * 100}%`).style("background", "#a50f15");
      });
    renderEmptyRow(table, 6, rows.length === 0);
  }

  /** Targets named next to targeting language. */
  function renderTargetTable() {
    const table = d3.select("#target-table");
    renderTableHead(table, [{ label: "Target" }, { label: "Report" }, { label: "Date" }, { label: "Sentence" }]);
    const seen = new Set();
    const rows = [];
    DATA.reports.forEach((report) => {
      if (!isReportSelected(report.id)) return;
      report.threat.targets.forEach((target) => {
        const key = `${target.name}|${report.id}`;
        if (!seen.has(key)) {
          seen.add(key);
          rows.push({ ...target, report });
        }
      });
    });
    table.select("caption").text(`Named targets (places mentioned next to plans, maps or attacks) - ${rows.length}`);
    table.select("tbody").selectAll("tr:not(.empty-row)").data(rows).join("tr").order().each(function (row) {
      const tr = d3.select(this).html("");
      tr.append("td").append("strong").text(row.name);
      cellButton(tr.append("td"), row.report.id, () => openReport(row.report.id));
      tr.append("td").text(row.report.date);
      tr.append("td").text(row.sentence);
    });
    renderEmptyRow(table, 4, rows.length === 0);
  }

  /** Quoted speech that contains code words or statements of intent. */
  function renderInterceptTable() {
    const table = d3.select("#intercept-table");
    renderTableHead(table, [{ label: "Report" }, { label: "Date" }, { label: "Quote" }, { label: "Code words" }]);
    const rows = [];
    DATA.reports.forEach((report) => {
      if (!isReportSelected(report.id)) return;
      report.threat.intercepts.forEach((intercept) => {
        if (intercept.code_terms.length || intercept.planned) rows.push({ ...intercept, report });
      });
    });
    table.select("caption").text(`Intercepted speech with code words or intentions - ${rows.length}`);
    table.select("tbody").selectAll("tr:not(.empty-row)").data(rows).join("tr").order().each(function (row) {
      const tr = d3.select(this).html("");
      cellButton(tr.append("td"), row.report.id, () => openReport(row.report.id));
      tr.append("td").text(row.report.date);
      tr.append("td").text(`"${row.quote}"`);
      tr.append("td").text(row.code_terms.join(", ") || "(intention)");
    });
    renderEmptyRow(table, 4, rows.length === 0);
  }

  // ================================================================== //
  // VIEW 3: WHEN / WHERE
  // ================================================================== //

  /** Events with a date, filtered by the status check boxes. */
  function visibleEvents() {
    return EVENTS.filter((event) => event.start && state.statuses.has(event.status));
  }

  /** Timeline: one lane per storyline, brush to select a time span. */
  const timelineView = (() => {
    const width = 1050;
    const laneHeight = 22;
    const margin = { top: 10, right: 20, bottom: 30, left: 260 };
    const lanes = DATA.threads.map((thread) => thread.thread_id);
    const height = margin.top + margin.bottom + laneHeight * lanes.length;
    const svg = d3.select("#timeline-chart").attr("viewBox", [0, 0, width, height]);
    const y = d3.scaleBand().domain(lanes).range([margin.top, height - margin.bottom]).paddingInner(0.1);
    const x = d3.scaleTime().range([margin.left, width - margin.right]);

    const bandLayer = svg.append("g");
    const axisLayer = svg.append("g").attr("class", "axis").attr("transform", `translate(0,${height - margin.bottom})`);
    const brushLayer = svg.append("g");
    const markLayer = svg.append("g");
    const labelLayer = svg.append("g");

    const brush = d3.brushX()
      .extent([[margin.left, margin.top], [width - margin.right, height - margin.bottom]])
      .on("end", (event) => {
        if (!event.sourceEvent) return;               // ignore programmatic clears
        if (!event.selection) {
          if (state.selection?.type === "dateRange") clearSelection();
          return;
        }
        select("dateRange", event.selection.map(x.invert));
      });
    brushLayer.call(brush);

    // Alternating lane backgrounds and clickable lane labels.
    bandLayer.selectAll("rect").data(lanes).join("rect").attr("class", "lane-band")
      .attr("x", margin.left).attr("width", width - margin.left - margin.right)
      .attr("y", (id) => y(id)).attr("height", y.bandwidth()).attr("fill", "#fff");
    const laneLabels = labelLayer.selectAll("text").data(lanes).join("text")
      .attr("class", "lane-label")
      .attr("x", margin.left - 8).attr("y", (id) => y(id) + y.bandwidth() / 2)
      .attr("dy", "0.35em").attr("text-anchor", "end")
      .text((id) => {
        const title = threadById.get(id).title;
        return `${id} ${title.length > 38 ? `${title.slice(0, 37)}...` : title}`;
      });
    laneLabels.append("title").text((id) => threadById.get(id).title);
    makeKeyboardSelectable(laneLabels, (id) => select("thread", id));

    const symbolFor = { planned: d3.symbolDiamond, occurred: d3.symbolCircle, background: d3.symbolSquare };

    function render() {
      const events = visibleEvents().filter((event) => event.thread_id);
      const domain = state.timeRange === "all" ? d3.extent(events, (e) => e.start) : TIME_RANGES.reports;
      x.domain(domain).nice();
      axisLayer.call(d3.axisBottom(x).ticks(width / 90));
      const inside = events.filter((e) => e.start >= x.domain()[0] && e.start <= x.domain()[1]);

      // Range events (e.g. hotel stays) as short bars behind the symbols.
      markLayer.selectAll("line.range").data(inside.filter((e) => e.end), (e) => e.index).join("line")
        .attr("class", "range")
        .attr("x1", (e) => x(e.start)).attr("x2", (e) => x(Math.min(e.end, x.domain()[1])))
        .attr("y1", (e) => y(e.thread_id) + y.bandwidth() / 2).attr("y2", (e) => y(e.thread_id) + y.bandwidth() / 2)
        .attr("stroke", (e) => STATUS_COLORS[e.status]).attr("stroke-width", 3).attr("stroke-opacity", 0.5);

      const marks = markLayer.selectAll("path").data(inside, (e) => e.index).join("path")
        .attr("d", (e) => d3.symbol(symbolFor[e.status], e.status === "planned" ? 90 : 45)())
        .attr("transform", (e) => `translate(${x(e.start)},${y(e.thread_id) + y.bandwidth() / 2})`)
        .attr("fill", (e) => STATUS_COLORS[e.status])
        .attr("stroke", "#fff").attr("stroke-width", 0.8)
        .attr("aria-label", (e) => `${e.date} ${e.status} event in ${e.report_id}`)
        .on("mousemove", (event, e) => showTooltip(event,
          `<strong>${escapeHtml(e.date)}${e.end_date ? ` to ${escapeHtml(e.end_date)}` : ""}</strong> - ${e.status}` +
          `${e.inferred_date ? " (date completed from context)" : ""}<br>${escapeHtml(e.report_id)}: ` +
          `${escapeHtml(e.sentence.slice(0, 220))}${e.sentence.length > 220 ? "..." : ""}` +
          `${e.places.length ? `<br>Where: ${escapeHtml(e.places.join("; "))}` : ""}`))
        .on("mouseleave", hideTooltip);
      makeKeyboardSelectable(marks, (e) => openReport(e.report_id));
      highlight();

      const outside = events.length - inside.length;
      const undated = EVENTS.filter((e) => !e.start && state.statuses.has(e.status)).length;
      d3.select("#timeline-legend").html(
        `<span><span class="legend-swatch" style="background:${STATUS_COLORS.planned}"></span>Planned</span>` +
        `<span><span class="legend-swatch" style="background:${STATUS_COLORS.occurred};border-radius:50%"></span>Occurred</span>` +
        `<span><span class="legend-swatch" style="background:${STATUS_COLORS.background}"></span>Background</span>` +
        `<span>${inside.length} events shown${outside ? `, ${outside} outside this range` : ""}` +
        `${undated ? `, ${undated} undated (listed in the table below)` : ""}. Select a mark to read its report.</span>`
      );
    }

    function highlight() {
      markLayer.selectAll("path, line.range").classed("is-dimmed", (e) => !isReportSelected(e.report_id));
      laneLabels.attr("font-weight", (id) => (state.selection?.type === "thread" && state.selection.id === id ? "bold" : null));
    }

    function clearBrush() {
      brushLayer.call(brush.move, null);
    }

    function init() {
      d3.selectAll(".status-filter").on("change", function () {
        if (this.checked) state.statuses.add(this.value);
        else state.statuses.delete(this.value);
        render();
        renderPlannedTable();
      });
      d3.select("#time-range").on("change", function () {
        state.timeRange = this.value;
        clearBrush();
        render();
      });
      render();
    }

    return { init, render, highlight, clearBrush };
  })();

  /**
   * Choropleth map: every US state and every other country named in the
   * reports is shaded by the threat points of its reports (only the selected
   * reports when something is selected). A thick outline marks a region where
   * a planned event takes place.
   */
  const mapView = (() => {
    const width = 1050;
    const height = 540;
    const US_COUNTRY_ID = "840";            // ISO numeric code; drawn as states instead
    const svg = d3.select("#map-chart").attr("viewBox", [0, 0, width, height]);
    const projection = d3.geoNaturalEarth1().fitExtent([[10, 10], [width - 10, height - 10]], { type: "Sphere" });
    const path = d3.geoPath(projection);
    const zoomLayer = svg.append("g");
    const regionLayer = zoomLayer.append("g");
    const outlineLayer = zoomLayer.append("g");
    let currentScale = 1;

    // Region rows from the pipeline, looked up by the name used in the map files.
    const regionByMapName = new Map(DATA.regions.map((region) => [`${region.layer}|${region.map_name}`, region]));
    const world = topojson.feature(window.WORLD_TOPOLOGY, window.WORLD_TOPOLOGY.objects.countries).features
      .filter((feature) => feature.id !== US_COUNTRY_ID)
      .map((feature) => ({ feature, region: regionByMapName.get(`country|${feature.properties.name}`) }));
    const states = topojson.feature(window.US_STATES_TOPOLOGY, window.US_STATES_TOPOLOGY.objects.states).features
      .map((feature) => ({ feature, region: regionByMapName.get(`state|${feature.properties.name}`) }));
    const shapes = [...world, ...states];

    const color = d3.scaleSequential(d3.interpolateOrRd);

    /** Threat points of a region, counting only reports in the selection. */
    function regionValue(region) {
      if (!region) return 0;
      return d3.sum(region.report_ids.filter(isReportSelected), (rid) => reportById.get(rid).threat.score);
    }

    /** Regions with a planned event, among the selected reports. */
    function plannedRegionKeys() {
      return new Set(EVENTS.filter((e) => e.status === "planned" && isReportSelected(e.report_id))
        .flatMap((e) => e.regions));
    }

    const zoom = d3.zoom().scaleExtent([1, 40]).on("zoom", (event) => {
      currentScale = event.transform.k;
      zoomLayer.attr("transform", event.transform);
      regionLayer.selectAll("path").style("stroke-width", 0.5 / currentScale);
      outlineLayer.selectAll("path").attr("stroke-width", 1.8 / currentScale);
    });
    svg.call(zoom);

    function zoomToRegion(regionName) {
      const [[lon0, lat0], [lon1, lat1]] = MAP_REGIONS[regionName];
      const [x0, y1] = projection([lon0, lat0]);
      const [x1, y0] = projection([lon1, lat1]);
      const scale = Math.min(40, 0.95 / Math.max((x1 - x0) / width, (y1 - y0) / height));
      const transform = d3.zoomIdentity.translate(width / 2, height / 2).scale(scale)
        .translate(-(x0 + x1) / 2, -(y0 + y1) / 2);
      svg.transition().duration(600).call(zoom.transform, transform);
    }

    function tooltipFor(shape) {
      const region = shape.region;
      if (!region) return `<strong>${escapeHtml(shape.feature.properties.name)}</strong><br>Not named in any report`;
      const selected = region.report_ids.filter(isReportSelected);
      const planned = EVENTS.filter((e) => e.status === "planned" && e.regions.includes(region.key) &&
        isReportSelected(e.report_id));
      return `<strong>${escapeHtml(region.name)}</strong>` +
        `<br>${state.selection ? `${selected.length} of ${region.report_ids.length}` : region.report_ids.length} report(s), ` +
        `${regionValue(region)} threat points` +
        `${region.cities.length ? `<br>Cities: ${escapeHtml(region.cities.slice(0, 6).join(", "))}` : ""}` +
        `${region.addresses.length ? `<br>Addresses: ${escapeHtml(region.addresses.slice(0, 3).join("; "))}` : ""}` +
        `${planned.length ? `<br><strong>Planned:</strong> ${planned.slice(0, 4)
          .map((e) => `${escapeHtml(e.date || "undated")} (${escapeHtml(e.report_id)})`).join(", ")}` : ""}`;
    }

    function render() {
      const paths = regionLayer.selectAll("path")
        .data(shapes)
        .join("path")
        .attr("class", "country")
        .attr("d", (shape) => path(shape.feature))
        .style("stroke-width", 0.5 / currentScale)
        .attr("aria-label", (shape) => shape.feature.properties.name)
        .on("mousemove", (event, shape) => showTooltip(event, tooltipFor(shape)))
        .on("mouseleave", hideTooltip);
      // Only regions named in the reports can be selected.
      makeKeyboardSelectable(paths.filter((shape) => shape.region), (shape) => select("region", shape.region.key));
      paths.filter((shape) => !shape.region).attr("tabindex", null).attr("role", null).on("click", null);
      highlight();
    }

    function highlight() {
      const values = new Map(shapes.map((shape) => [shape, regionValue(shape.region)]));
      const named = (shape) => shape.region && shape.region.report_ids.some(isReportSelected);
      color.domain([0, Math.max(1, d3.max(values.values()))]);
      // A region named in the selected reports always gets at least a light tint,
      // even when its reports contain no threat terms (e.g. the cruise bookings).
      const minimumTint = 0.12 * color.domain()[1];
      // Inline styles, because the .country CSS rule sets the default fill and stroke.
      regionLayer.selectAll("path")
        .style("fill", (shape) => (named(shape) ? color(Math.max(values.get(shape), minimumTint)) : null))
        .style("stroke", (shape) => (state.selection?.type === "region" && shape.region?.key === state.selection.id
          ? "#111" : null))
        .style("cursor", (shape) => (shape.region ? "pointer" : null));

      const planned = plannedRegionKeys();
      outlineLayer.selectAll("path")
        .data(shapes.filter((shape) => shape.region && planned.has(shape.region.key)), (shape) => shape.region.key)
        .join("path")
        .attr("d", (shape) => path(shape.feature))
        .attr("fill", "none")
        .attr("stroke", "#111")
        .attr("stroke-width", 1.8 / currentScale)
        .attr("pointer-events", "none");
      renderLegend(color.domain()[1]);
    }

    function renderLegend(maxValue) {
      const unmapped = regionByKey.get("USA");
      const legend = d3.select("#map-legend").html("");
      legend.append("span").html(
        `<span class="legend-swatch" style="background:${color(0.12 * maxValue)}"></span>named, few or no threat terms ` +
        `<span class="legend-swatch" style="background:${color(maxValue)}"></span>high threat points ` +
        `(darkest = ${maxValue}${state.selection ? " in the current selection" : ""})`);
      legend.append("span").html(
        '<span class="legend-swatch" style="background:#fff;border:2px solid #111"></span>Black outline = a planned event takes place here');
      legend.append("span").text("Scroll to zoom, drag to pan, select a state or country to focus on it.");
      if (unmapped) {
        const note = legend.append("span");
        note.append("span").text(`${unmapped.report_ids.length} report(s) name the USA without a state: `);
        cellButton(note, "show them", () => select("region", "USA")).style("display", "inline").style("width", "auto");
      }
    }

    function init() {
      d3.selectAll(".map-zoom").on("click", function () { zoomToRegion(this.dataset.region); });
      render();
    }

    return { init, render, highlight };
  })();

  /** Table of planned events, filtered by the selection. */
  function renderPlannedTable() {
    const table = d3.select("#planned-table");
    renderTableHead(table, [{ label: "Date" }, { label: "Where" }, { label: "Who" }, { label: "Report" }, { label: "What was said" }]);
    const span = state.selection?.type === "dateRange" ? state.selection.id : null;
    const rows = EVENTS.filter((e) => e.status === "planned" && isReportSelected(e.report_id) &&
      (!span || (e.start && e.start >= span[0] && e.start <= span[1])))
      .sort((a, b) => (a.start ?? Infinity) - (b.start ?? Infinity));
    table.select("caption").text(`Planned events, earliest first - ${rows.length}`);
    table.select("tbody").selectAll("tr:not(.empty-row)").data(rows, (e) => e.index).join("tr").order().each(function (e) {
      const tr = d3.select(this).html("");
      tr.append("td").append("strong").text(e.date ? `${e.date}${e.end_date ? ` to ${e.end_date}` : ""}` : "undated");
      tr.append("td").text(e.places.join("; ") || "-");
      const who = tr.append("td");
      e.personIds.forEach((pid) => cellButton(who, personName(pid), () => select("person", pid)));
      cellButton(tr.append("td"), e.report_id, () => openReport(e.report_id));
      tr.append("td").text(e.sentence);
    });
    renderEmptyRow(table, 5, rows.length === 0);
  }

  // ================================================================== //
  // REPORTS
  // ================================================================== //

  function openReport(reportId) {
    state.openReportId = reportId;
    showView("reports");
    renderReportReader();
    document.getElementById("report-reader").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function renderReportTable() {
    const table = d3.select("#report-table");
    renderTableHead(table, [
      { label: "ID" }, { label: "Date" }, { label: "Source" }, { label: "People" },
      { label: "Threat points" }, { label: "Storyline" },
    ]);
    const query = state.search.trim().toLowerCase();
    const rows = DATA.reports.filter((report) => isReportSelected(report.id) && (!query ||
      report.description.toLowerCase().includes(query) ||
      report.source.toLowerCase().includes(query) ||
      report.persons.some((pid) => personName(pid).toLowerCase().includes(query))));
    d3.select("#report-caption").text(`${rows.length} of ${DATA.reports.length} reports` +
      `${state.selection ? " in the current selection" : ""}${query ? ` matching "${state.search}"` : ""}`);

    table.select("tbody").selectAll("tr:not(.empty-row)").data(rows, (r) => r.id).join("tr").order()
      .classed("is-connected", (r) => r.id === state.openReportId)
      .each(function (report) {
        const tr = d3.select(this).html("");
        cellButton(tr.append("td"), report.id, () => openReport(report.id), "Read this report");
        tr.append("td").text(report.date);
        tr.append("td").text(report.source || "-");
        const people = tr.append("td");
        report.persons.forEach((pid) => cellButton(people, personName(pid), () => select("person", pid)));
        tr.append("td").text(report.threat.score);
        const threadCell = tr.append("td");
        if (report.thread_id) {
          cellButton(threadCell, report.thread_id, () => select("thread", report.thread_id),
            threadById.get(report.thread_id).title);
        }
      });
    renderEmptyRow(table, 6, rows.length === 0);
  }

  /**
   * Split a report's text into spans so that names become selectable
   * buttons and threat terms / code words are highlighted. Text is added
   * with textContent only, never as HTML.
   */
  function buildHighlightedText(container, report) {
    const text = report.description;
    const spans = [];
    report.mentions.forEach((mention) => {
      spans.push({ start: mention.start, end: mention.start + mention.surface.length, kind: "person", id: mention.entity_id });
    });
    const addTerm = (term, kind, label) => {
      if (!term) return;
      const pattern = new RegExp(`(^|[^\\w-])(${term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")})(?![\\w-])`, "gi");
      for (const match of text.matchAll(pattern)) {
        const start = match.index + match[1].length;
        spans.push({ start, end: start + match[2].length, kind, label });
      }
    };
    report.threat.intercepts.forEach((intercept) => intercept.code_terms.forEach((term) => addTerm(term, "code", "possible code word")));
    Object.entries(report.threat.terms).forEach(([category, terms]) =>
      terms.forEach((term) => addTerm(term, "threat", CATEGORY_LABELS[category])));

    // Keep the first span at any position (names, then code words, then threat terms).
    spans.sort((a, b) => a.start - b.start || (a.kind === "person" ? -1 : 1));
    let cursor = 0;
    spans.forEach((span) => {
      if (span.start < cursor) return;
      container.append("span").text(text.slice(cursor, span.start));
      const piece = text.slice(span.start, span.end);
      if (span.kind === "person") {
        container.append("button").attr("type", "button").attr("class", "data-reference")
          .classed("is-connected", state.selection?.persons.has(span.id) && state.selection.type === "person")
          .attr("title", `Focus on ${personName(span.id)}`)
          .text(piece).on("click", () => select("person", span.id));
      } else {
        container.append("mark").attr("class", span.kind === "code" ? "code-word" : "threat-term")
          .attr("title", span.label).text(piece);
      }
      cursor = span.end;
    });
    container.append("span").text(text.slice(cursor));
  }

  function renderReportReader() {
    const reader = d3.select("#report-reader");
    const report = reportById.get(state.openReportId);
    if (!report) {
      reader.attr("hidden", true);
      return;
    }
    reader.attr("hidden", null).html("");
    reader.append("h3").text(`${report.id} - ${report.date || "undated"} - ${report.source || "source not given"}`);

    const meta = reader.append("div").attr("class", "detail-meta");
    if (report.references.length) {
      meta.append("span").text("References: ");
      report.references.forEach((rid) => {
        if (reportById.has(rid)) {
          meta.append("button").attr("type", "button").attr("class", "data-reference").text(rid)
            .on("click", () => openReport(rid));
          meta.append("span").text(" ");
        }
      });
    }
    if (report.thread_id) {
      meta.append("span").text(" Storyline: ");
      meta.append("button").attr("type", "button").attr("class", "data-reference").text(report.thread_id)
        .attr("title", threadById.get(report.thread_id).title)
        .on("click", () => select("thread", report.thread_id));
    }
    const categories = Object.keys(report.threat.categories).map((key) => CATEGORY_LABELS[key]);
    meta.append("div").text(`Threat points: ${report.threat.score}${categories.length ? ` (${categories.join(", ")})` : ""}`);

    buildHighlightedText(reader.append("p").attr("class", "report-text"), report);

    const places = report.places.map((place) => place.label).filter(Boolean);
    if (places.length) reader.append("div").attr("class", "detail-meta").text(`Places: ${places.join("; ")}`);
    const orgs = report.organizations.map((id) => orgById.get(id)?.name).filter(Boolean);
    if (orgs.length) reader.append("div").attr("class", "detail-meta").text(`Organisations: ${orgs.join("; ")}`);

    const legend = reader.append("div").attr("class", "legend");
    legend.html('<span><span class="legend-swatch" style="background:#e8f2fe"></span>Person (select to focus)</span>' +
      '<span><span class="legend-swatch" style="background:#f9d3cf"></span>Threat term</span>' +
      '<span><span class="legend-swatch" style="background:#e3d4f5"></span>Possible code word</span>');
    const actions = reader.append("div").attr("class", "connection-actions");
    actions.append("button").attr("type", "button").text("Focus every view on this report")
      .on("click", () => select("report", report.id));
    actions.append("button").attr("type", "button").text("Close")
      .on("click", () => {
        state.openReportId = null;
        renderReportReader();
        renderReportTable();
      });
  }

  // ================================================================== //
  // DATA QUALITY
  // ================================================================== //

  /** Fill one review table: columns [{label, value(row, cell)}]. */
  function renderReviewTable(tableId, columns, rows) {
    const table = d3.select(`#${tableId}`);
    renderTableHead(table, columns.map((column) => ({ label: column.label })));
    table.select("tbody").selectAll("tr:not(.empty-row)").data(rows).join("tr").order().each(function (row) {
      const tr = d3.select(this).html("");
      columns.forEach((column) => column.value(row, tr.append("td")));
    });
    table.select("tbody").selectAll("tr.empty-row").remove();
    if (!rows.length) {
      table.select("tbody").append("tr").attr("class", "empty-row")
        .append("td").attr("colspan", columns.length).text("Nothing to review.");
    }
  }

  /** Cell helpers for review tables. */
  const textCell = (key) => (row, cell) => cell.text(row[key] ?? "");
  const reportCell = (key) => (row, cell) => {
    if (row[key] && reportById.has(row[key])) cellButton(cell, row[key], () => openReport(row[key]));
    else cell.text(row[key] || "-");
  };

  function renderQualityView() {
    const quality = DATA.quality;
    d3.select("#quality-summary").text(
      `${quality.place_issues.length} unresolved place(s), ${quality.name_issues.length} name mismatch(es), ` +
      `${quality.probable_merges.length} probable merge(s) to confirm, ` +
      `${quality.organizations_found_in_text.length} organisation mention(s) found in the text, ` +
      `${quality.suggested_terms.length} suggested ` +
      `threat term(s), ${quality.place_corrections.length} automatic place correction(s).`
    );

    renderReviewTable("place-issue-table", [
      { label: "Report", value: reportCell("report_id") },
      { label: "Place as written", value: textCell("place") },
      { label: "Problem", value: (row, cell) => cell.text(`${row.type}: ${row.detail}`) },
    ], quality.place_issues);

    renderReviewTable("name-issue-table", [
      { label: "Report", value: reportCell("report_id") },
      { label: "Detail", value: textCell("detail") },
    ], quality.name_issues);

    renderReviewTable("merge-table", [
      { label: "Person", value: (row, cell) => cellButton(cell, row.person, () => select("person", row.person_id)) },
      { label: "Names merged", value: (row, cell) => cell.text(`${row.name_a} = ${row.name_b}`) },
      { label: "Method", value: textCell("method") },
      { label: "Evidence", value: textCell("evidence") },
      { label: "Report", value: reportCell("report_id") },
    ], quality.probable_merges);

    renderReviewTable("org-text-table", [
      { label: "Organisation", value: (row, cell) => cell.append("strong").text(row.name) },
      { label: "Report", value: reportCell("report_id") },
      { label: "Sentence", value: textCell("sentence") },
    ], quality.organizations_found_in_text);

    renderReviewTable("org-merge-table", [
      { label: "Shown as", value: (row, cell) => cell.append("strong").text(row.canonical) },
      { label: "Also written as", value: (row, cell) => cell.text(row.variants.join("; ")) },
    ], quality.organization_merges);

    renderReviewTable("code-word-table", [
      { label: "Term", value: (row, cell) => cell.append("strong").text(row.term) },
      { label: "Quoted in (reports)", value: textCell("quoted_in") },
      { label: "In narrative (reports)", value: textCell("narrative_in") },
      { label: "Reports", value: (row, cell) => row.reports.forEach((rid) => cellButton(cell, rid, () => openReport(rid))) },
    ], quality.code_words);
    d3.select("#confirmed-code-words").html("")
      .call((note) => {
        note.append("span").text("Also highlighted - one-off code words confirmed by an analyst in ");
        note.append("code").text("config/lexicon.json");
        note.append("span").text(`: ${quality.confirmed_code_words.join(", ") || "none"}.`);
      });

    renderReviewTable("suggested-term-table", [
      { label: "Term", value: (row, cell) => cell.append("strong").text(row.term) },
      { label: "Threat sentences", value: textCell("threat_sentences") },
      { label: "Other sentences", value: textCell("other_sentences") },
      { label: "Strength", value: textCell("score") },
      { label: "Example", value: (row, cell) => {
        const example = row.examples[0];
        cellButton(cell, example.report_id, () => openReport(example.report_id));
        cell.append("span").text(example.sentence);
      } },
    ], quality.suggested_terms);

    d3.select("#correction-summary").text(
      `Automatic place corrections (${quality.place_corrections.length}) - select to show`);
    renderReviewTable("correction-table", [
      { label: "Report", value: reportCell("report_id") },
      { label: "Change", value: textCell("type") },
      { label: "Before", value: textCell("before") },
      { label: "After", value: textCell("after") },
    ], quality.place_corrections);
  }

  // ------------------------------------------------------------------ //
  // Update everything after the selection changes
  // ------------------------------------------------------------------ //
  function updateAll() {
    hideTooltip();
    renderSelectionPanel();
    // The network is rebuilt only if the selected person was hidden by the score filter.
    if (state.selection?.type === "person" && !d3.select("#network-chart").selectAll("path")
      .filter((node) => node.id === state.selection.id).size()) {
      networkView.render();
    } else {
      networkView.highlight();
    }
    renderSuspectTable();
    renderPersonDetail();
    renderCategoryChart();
    renderThreadTable();
    renderTargetTable();
    renderInterceptTable();
    timelineView.highlight();
    mapView.highlight();
    renderPlannedTable();
    renderReportTable();
    renderReportReader();
  }

  function init() {
    const plannedCount = EVENTS.filter((e) => e.status === "planned").length;
    d3.select("#dataset-stats").text(
      `Dataset: ${DATA.reports.length} reports, ${DATA.persons.length} people after merging aliases, ` +
      `${DATA.threads.length} storylines, ${plannedCount} planned events.`
    );
    d3.select("#score-legend").selectAll("span").data(Object.entries(COMPONENT_LABELS)).join("span")
      .html(([key, label]) => `<span class="legend-swatch" style="background:${COMPONENT_COLORS(key)}"></span>${label}`);
    d3.select("#toggle-suspects").on("click", () => {
      state.showAllSuspects = !state.showAllSuspects;
      renderSuspectTable();
    });
    d3.select("#report-search").on("input", function () {
      state.search = this.value;
      renderReportTable();
    });
    initTabs();
    renderQualityView();
    networkView.init();
    timelineView.init();
    mapView.init();
    updateAll();
  }

  init();
})();
