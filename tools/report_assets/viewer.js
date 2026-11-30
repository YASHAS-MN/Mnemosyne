"use strict";
(() => {
  const data = JSON.parse(document.getElementById("report-data").textContent);
  const $ = id => document.getElementById(id);
  const ns = new Map(data.graph.nodes.map(n => [n.id, n]));
  const es = data.graph.edges;
  const findings = data.findings;
  const findingMap = new Map(findings.map(f => [f.id, f]));
  const focused = data.focused.edges.map(e => Number(e.source_edge_index));
  const support = new Set(findings.flatMap(f => f.support_edge_indices.map(Number)));
  const incident = new Map();
  const ordered = es.map((_, i) => i).sort((a, b) => {
    const x = BigInt(es[a].timestamp_ns), y = BigInt(es[b].timestamp_ns);
    return x < y ? -1 : x > y ? 1 : a - b;
  });
  const rank = new Map(ordered.map((i, p) => [i, p]));
  // Stable reference across every filter: earliest reconstructed edge, not
  // capture start or wall-clock time. Exact arithmetic before formatting.
  const timeOrigin = ordered.length ? BigInt(es[ordered[0]].timestamp_ns) : null;
  function duration(ns) {
    const negative = ns < 0n;
    const abs = negative ? -ns : ns;
    const sign = negative ? "−" : "+";
    if (abs === 0n) return "0 s";
    const units = [[3600000000000n,"h"],[60000000000n,"min"],
      [1000000000n,"s"],[1000000n,"ms"],[1000n,"µs"],[1n,"ns"]];
    const [scale, unit] = units.find(([size]) => abs >= size);
    const whole = abs / scale;
    const fraction = ((abs % scale)*1000n / scale).toString().padStart(3,"0").replace(/0+$/,"");
    return sign + whole + (fraction ? "." + fraction : "") + " " + unit;
  }
  function elapsed(value) {
    if (value == null || timeOrigin === null) return "Unavailable";
    return duration(BigInt(value)-timeOrigin);
  }
  for (const i of ordered) {
    const e = es[i];
    for (const key of new Set([e.src, e.dst])) {
      if (!incident.has(key)) incident.set(key, []);
      incident.get(key).push(i);
    }
  }
  const PAGE = 50, NODE_CAP = 24, GROUP_CAP = 48;
  let activeFinding = findings[0]?.id || "", activeNode = "";
  let selection = [], selectedBundle = null, previewBundle = null, pages = {finding: 0, timeline: 0, entity: 0};
  let bounds = [0, 0, 1000, 640], view = bounds.slice(), drag = null;

  function el(tag, text, cls) {
    const n = document.createElement(tag);
    if (text !== undefined) n.textContent = String(text);
    if (cls) n.className = cls;
    return n;
  }
  function button(text, fn) {
    const b = el("button", text);
    b.type = "button";
    b.addEventListener("click", fn);
    return b;
  }
  function option(select, value, label) {
    const o = el("option", label); o.value = value; select.append(o);
  }
  function show(id) {
    for (const b of document.querySelectorAll("[data-tab]")) {
      const selected = b.dataset.tab === id;
      b.setAttribute("aria-selected", String(selected));
      $(b.dataset.tab).hidden = !selected;
    }
    if (id === "graph") draw();
    if (id === "timeline") renderTimeline();
    if (id === "entities") renderEntities();
  }
  function kind(n) { return n.type.replace(/^NODE_/, ""); }
  function name(n) {
    if (n.type === "NODE_PROCESS") return n.comm || "(unlabelled process)";
    if (n.type === "NODE_MEMFD") return n.name || "(unnamed memfd)";
    if (n.type === "NODE_FS_OBJECT") return n.path || "(unknown path)";
    return n.ip_str ? n.ip_str + ":" + n.port : n.id;
  }
  function identity(n) {
    if (n.type === "NODE_PROCESS") return "PID " + n.pid + " · start " + elapsed(n.start_time_ns);
    if (n.type === "NODE_MEMFD") return "Token " + n.object_token;
    if (n.type === "NODE_FS_OBJECT") return "Device " + n.dev_id + " · inode " + n.inode_no;
    return n.id;
  }
  function label(id) { const n = ns.get(id); return n ? name(n) + " · " + identity(n) : id; }
  function state(n) {
    if (n.type === "NODE_PROCESS") return n.is_alive === false ? "Exit observed" : "Exit not observed";
    if (n.type === "NODE_MEMFD") return n.is_destroyed === true ? "Destruction observed" : "Destruction not observed";
    if (n.type === "NODE_FS_OBJECT") return n.is_unlinked === true ? "Unlink observed" : "Unlink not observed";
    return "Endpoint observation";
  }
  function nodeDetails(n) {
    const d = {...n, observed_state: state(n)};
    delete d.is_alive; delete d.is_destroyed; delete d.is_unlinked;
    if (n.type === "NODE_PROCESS") { d.last_recorded_label = d.comm; delete d.comm; }
    if (n.type === "NODE_PROCESS") d.start_relative_to_first_edge = elapsed(n.start_time_ns);
    return d;
  }
  function edgeDetails(i) {
    const d = {...es[i], source_edge_index: String(i), elapsed_from_first_edge: elapsed(es[i].timestamp_ns)};
    if (d.type === "EDGE_MEMFD_WRITE") {
      d.requested_bytes = d.bytes; delete d.bytes; d.write_outcome = "not captured";
    }
    if (d.type === "EDGE_CONNECT") {
      delete d.result; d.connection_outcome = "not established by entry observation";
    }
    return d;
  }
  function shortType(type) {
    const labels = {EDGE_FORK:"Fork", EDGE_MEMFD_CREATE:"Create memfd", EDGE_FD_INSTALLED:"Install FD",
      EDGE_FD_CLOSED:"Close FD", EDGE_MEMFD_WRITE:"Write attempt", EDGE_MEMFD_EXEC_ATTEMPT:"Exec attempt",
      EDGE_MEMFD_EXEC_SUCCESS:"Memfd exec success", EDGE_FS_EXEC_SUCCESS:"FS exec success",
      EDGE_UNLINK:"Unlink / rmdir", EDGE_CONNECT:"Connect observation"};
    return labels[type] || type;
  }
  function ruleName(rule) {
    return ({memfd_execution_observed:"Memory-backed execution",
      memfd_attempt_without_observed_success:"Attempt · success not observed",
      executed_object_later_unlinked:"Executed object later unlinked"})[rule] || rule;
  }
  function jsonText(value) { return JSON.stringify(value, null, 2); }
  function page(key, values, target, render) {
    const max = Math.max(0, Math.ceil(values.length / PAGE) - 1);
    pages[key] = Math.min(pages[key], max);
    const start = pages[key] * PAGE;
    render(values.slice(start, start + PAGE));
    const prev = button("Previous", () => { pages[key]--; page(key, values, target, render); });
    const next = button("Next", () => { pages[key]++; page(key, values, target, render); });
    prev.disabled = pages[key] === 0; next.disabled = pages[key] === max;
    $(target).replaceChildren(prev, el("span", (values.length ? start + 1 : 0) + "–" +
      Math.min(start + PAGE, values.length) + " / " + values.length), next);
  }
  function setFinding(id) {
    activeFinding = id;
    $("graph-finding").value = id;
    pages.timeline = 0;
  }
  function openFinding(f, tab) {
    setFinding(f.id);
    activeNode = "";
    selection = [];
    clearSelection();
    $("graph-mode").value = "finding";
    $("graph-type").value = "";
    $("direction").value = "";
    $("timeline-scope").value = "finding";
    $("timeline-type").value = "";
    $("timeline-search").value = "";
    $("timeline-detail").textContent = jsonText(f);
    show(tab);
  }
  function renderFindings() {
    const rule = $("rule-filter").value;
    const filtered = findings.filter(f => !rule || f.rule === rule);
    page("finding", filtered, "finding-pages", rows => {
      const list = $("finding-list");
      list.replaceChildren();
      if (!rows.length) list.append(el("p", "No findings match these rules. This does not establish absence of compromise.", "muted"));
      for (const f of rows) {
        const cls = f.rule.includes("without_observed_success") ? "finding attempt" :
          f.rule.includes("unlinked") ? "finding unlink" : "finding";
        const article = el("article", undefined, cls);
        article.append(el("span", f.id + " / " + ruleName(f.rule), "eyebrow"),
          el("h3", f.description), el("p", label(f.actor) + " → " + label(f.object), "meta"),
          el("p", f.support_edge_indices.length + " supporting · " + f.context_edge_indices.length +
            " context relationships · raw seq. " + f.support_records.slice(0, 12).map(r => r.seq_num).join(", ") +
            (f.support_records.length > 12 ? " …" : ""), "meta"));
        const list = el("ul");
        for (const u of f.uncertainty) list.append(el("li", u));
        const actions = el("div", undefined, "toolbar");
        actions.append(button("Investigate graph", () => openFinding(f, "graph")),
          button("Inspect timeline & records", () => openFinding(f, "timeline")));
        article.append(list, actions);
        $("finding-list").append(article);
      }
    });
  }
  function findingEdges() {
    const f = findingMap.get(activeFinding);
    return f ? [...new Set([...f.support_edge_indices, ...f.context_edge_indices].map(Number))] : [];
  }
  function scopeEdges(scope) {
    if (scope === "finding") return findingEdges();
    if (scope === "entity") return incident.get(activeNode) || [];
    if (scope === "selection") return selection;
    if (scope === "full") return ordered;
    return focused;
  }
  function directionFilter(indices) {
    const dir = $("direction").value;
    if (!activeNode || !dir) return indices;
    return indices.filter(i => es[i][dir === "out" ? "src" : "dst"] === activeNode);
  }
  function clearSelection() {
    $("selection-title").textContent = "Relationship details";
    $("selection-label").textContent = "Select an arrow to see its events, or a node to inspect its identity.";
    $("selection-events").replaceChildren();
    $("selection-detail").textContent = "";
    $("selection-raw").hidden = true;
    $("selection-raw").open = false;
    selectedBundle = previewBundle = null;
    updateBundleHighlight();
    $("expand-node").disabled = true;
    $("selection-timeline").disabled = true;
  }
  function field(title, value) {
    const row=el("div",undefined,"selection-field");
    row.append(el("span",title),el("strong",value));
    return row;
  }
  function selectNode(key) {
    activeNode = key;
    selection = [];
    selectedBundle = previewBundle = null;
    updateBundleHighlight();
    const n=ns.get(key);
    $("selection-title").textContent = "Entity details";
    $("selection-label").textContent = name(n);
    const details=$("selection-events");
    details.replaceChildren(field("Identity",identity(n)),field("Type",kind(n)),field("Recorded state",state(n)));
    $("selection-detail").textContent = jsonText(nodeDetails(n));
    $("selection-raw").hidden = false;
    $("selection-raw").open = false;
    $("expand-node").disabled = false;
    $("selection-timeline").disabled = false;
  }
  function updateBundleHighlight() {
    // Explicit SVG attribute lookup; do not depend on HTML-only row mapping.
    const current = selectedBundle ?? previewBundle;
    for (const item of document.querySelectorAll("[data-bundle]")) {
      const active = current !== null && item.getAttribute("data-bundle") === current;
      item.classList.toggle("bundle-highlight", active);
      item.classList.toggle("bundle-dim", current !== null && !active);
      item.setAttribute("aria-pressed", String(item.getAttribute("data-bundle") === selectedBundle));
    }
  }
  function bundleTypes(group) {
    const counts = new Map();
    for (const i of group.indices) {
      const type = es[i].type;
      counts.set(type, (counts.get(type) || 0) + 1);
    }
    return [...counts].map(([type, count]) => shortType(type) + (count > 1 ? " ×" + count : ""));
  }
  function bindBundle(item, group) {
    item.setAttribute("data-bundle",group.id);
    const preview = () => { previewBundle = group.id; updateBundleHighlight(); };
    const endPreview = () => { if (previewBundle === group.id) previewBundle = null; updateBundleHighlight(); };
    item.addEventListener("pointerenter", preview);
    item.addEventListener("pointerleave", endPreview);
    item.addEventListener("focus", preview);
    item.addEventListener("blur", endPreview);
  }
  function selectGroup(group) {
    selectedBundle = group.id;
    previewBundle = null;
    selection = [...group.indices].sort((a,b) => rank.get(a)-rank.get(b));
    updateBundleHighlight();
    $("selection-title").textContent = "Selected relationship";
    $("selection-label").textContent = selection.length + " observed edge" +
      (selection.length===1?"":"s") + " · " + group.supportCount + " supporting";
    const source=ns.get(group.src), target=ns.get(group.dst), details=$("selection-events");
    const endpoints=el("div",undefined,"selection-endpoints");
    endpoints.append(field("From",name(source)+" · "+identity(source)),
      field("To",name(target)+" · "+identity(target)));
    details.replaceChildren(endpoints);
    const events=el("div",undefined,"selected-events");
    events.append(el("h4","Observed events"));
    for (const i of selection.slice(0,30)) {
      const e=es[i], row=el("div",undefined,"selected-event");
      const title=shortType(e.type)+(e.type==="EDGE_UNLINK"?" · "+e.status:"");
      row.append(el("strong",title),
        el("span",elapsed(e.timestamp_ns)+" · record "+(e.record?.seq_num??"unavailable"),"muted"));
      if (group.supportIndices.has(i)) row.append(el("small","Supports finding","support-label"));
      if (e.type==="EDGE_MEMFD_WRITE") row.append(el("small","Requested bytes: "+(e.bytes??"unknown")));
      if (e.fd!==undefined) row.append(el("small","FD: "+e.fd));
      if (e.duration_ns!==undefined) row.append(el("small","Observed duration: "+
        (e.duration_ns==="unknown"?"unknown":duration(BigInt(e.duration_ns)).replace(/^\+/,""))));
      const exact=el("details");
      exact.append(el("summary","Exact record attributes"),el("pre",jsonText(edgeDetails(i))));
      row.append(exact); events.append(row);
    }
    if(selection.length>30) events.append(el("p","Showing first 30 events. Open timeline for all "+selection.length+".","muted"));
    details.append(events);
    $("selection-detail").textContent = jsonText({
      relationships: bundleTypes(group), count: String(selection.length),
      supporting_count: String(group.supportCount),
      shown: String(Math.min(30, selection.length)), edges: selection.slice(0,30).map(edgeDetails),
      note: "All selected edges are available in the timeline."
    });
    $("selection-raw").hidden = false;
    $("selection-raw").open = false;
    $("expand-node").disabled = true;
    $("selection-timeline").disabled = false;
  }
  function openEntity(n) {
    selectNode(n.id);
    $("graph-mode").value = "entity";
    $("graph-type").value = ""; $("direction").value = "";
    $("timeline-scope").value = "entity"; pages.timeline = 0;
    show("graph");
  }
  const SVG = "http://www.w3.org/2000/svg";
  function sv(tag, attrs, text) {
    const n = document.createElementNS(SVG, tag);
    for (const [k,v] of Object.entries(attrs || {})) n.setAttribute(k, String(v));
    if (text !== undefined) n.textContent = String(text);
    return n;
  }
  function activate(node, fn) {
    node.setAttribute("tabindex", "0"); node.setAttribute("role", "button");
    node.addEventListener("click", fn);
    node.addEventListener("keydown", e => {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fn(); }
    });
  }
  function trim(s, n) { s = String(s); return s.length > n ? s.slice(0,n-1) + "…" : s; }
  function applyView() { $("network").setAttribute("viewBox", view.join(" ")); }
  function draw() {
    const svg = $("network"); svg.replaceChildren();
    const previousBundle = selectedBundle;
    previewBundle = null;
    const mode = $("graph-mode").value, type = $("graph-type").value;
    const directionEnabled = mode === "entity";
    $("direction").disabled = !directionEnabled;
    $("graph-finding").disabled = mode !== "finding";
    let indices = scopeEdges(mode).filter(i => !type || es[i].type === type);
    if (directionEnabled) indices = directionFilter(indices);
    const preferred = new Set(mode === "finding" ?
      (findingMap.get(activeFinding)?.support_edge_indices || []).map(Number) : support);
    indices = [...indices].sort((a,b) => Number(preferred.has(b)) - Number(preferred.has(a)) || rank.get(a) - rank.get(b));
    const groups = new Map(), keys = new Set();
    if (mode === "entity" && ns.has(activeNode)) keys.add(activeNode);
    for (const i of indices) {
      const e = es[i], key = JSON.stringify([e.src,e.dst]);
      if (groups.has(key)) { groups.get(key).indices.push(i); continue; }
      const count = [...new Set([e.src,e.dst])].filter(k => !keys.has(k)).length;
      if (groups.size >= GROUP_CAP || keys.size + count > NODE_CAP) continue;
      groups.set(key, {id:key, src:e.src, dst:e.dst, indices:[i]});
      keys.add(e.src); keys.add(e.dst);
    }
    for (const g of groups.values()) {
      g.supportIndices = new Set(g.indices.filter(i => preferred.has(i)));
      g.supportCount = g.supportIndices.size;
    }
    if (previousBundle !== null && !groups.has(previousBundle)) {
      selection = [];
      clearSelection();
    }
    const shown = [...groups.values()].reduce((n,g) => n + g.indices.length,0);
    $("graph-note").textContent = keys.size + " nodes · " + shown + "/" + indices.length +
      " matching edges displayed in " + groups.size + " directed bundles. " +
      (shown < indices.length ? "Drawing limit reached; narrow filters or use the timeline." : "No matching edge omitted.");
    if (!keys.size) {
      bounds = [0,0,1000,640]; view = bounds.slice(); applyView();
      svg.append(sv("text",{x:500,y:300,"text-anchor":"middle",fill:"#526575"},"No matching relationships"));
      return;
    }
    // Type-separated two-column layout. Keep involved process generations distinct.
    const left = [...keys].filter(k => ns.get(k).type === "NODE_PROCESS");
    const right = [...keys].filter(k => ns.get(k).type !== "NODE_PROCESS");
    const h = Math.max(540, Math.max(left.length,right.length) * 94 + 140);
    const w = 1000, pos = new Map();
    function place(list,x) {
      list.forEach((k,i) => pos.set(k,{x,y:70+(i+0.5)*(h-140)/list.length}));
    }
    place(left,220); place(right,780);
    bounds = [0,0,w,h]; view = bounds.slice(); applyView();
    const defs = sv("defs");
    const marker = sv("marker",{id:"arrow",markerWidth:8,markerHeight:8,refX:7,refY:4,orient:"auto",markerUnits:"userSpaceOnUse"});
    marker.append(sv("path",{d:"M0 0 L8 4 L0 8 Z",fill:"#687d8f"})); defs.append(marker); svg.append(defs);
    svg.append(sv("text",{x:220,y:28,"text-anchor":"middle",fill:"#526575","font-size":13},"PROCESS GENERATIONS"),
      sv("text",{x:780,y:28,"text-anchor":"middle",fill:"#526575","font-size":13},"OBJECTS & ENDPOINTS"));
    // One arrow per directed endpoint pair; no free-floating text labels.
    // Reciprocal pairs use separate paths; selected arrows expose their events.
    for (const g of groups.values()) {
      const a=pos.get(g.src), b=pos.get(g.dst);
      const reciprocal=g.src!==g.dst && groups.has(JSON.stringify([g.dst,g.src]));
      const offset=reciprocal?10:0;
      let d;
      if (g.src === g.dst) {
        d = "M "+(a.x-52)+" "+(a.y-30)+" C "+(a.x-120)+" "+(a.y-90)+" "+(a.x+120)+" "+(a.y-90)+" "+(a.x+52)+" "+(a.y-30);
      } else if (a.x === b.x) {
        const side=a.x<500?-1:1, x=a.x+side*115, bend=x+side*(a.y<b.y?48:80);
        d="M "+x+" "+(a.y-offset)+" C "+bend+" "+(a.y-offset)+" "+bend+" "+(b.y+offset)+" "+x+" "+(b.y+offset);
      } else {
        const dir=b.x>a.x?1:-1, x1=a.x+dir*115, x2=b.x-dir*115;
        const y1=a.y+dir*offset, y2=b.y+dir*offset;
        const mx=(x1+x2)/2;
        d="M "+x1+" "+y1+" C "+mx+" "+y1+" "+mx+" "+y2+" "+x2+" "+y2;
      }
      const description=label(g.src)+" → "+label(g.dst)+" | "+bundleTypes(g).join(" · ");
      const item=sv("g",{class:"relation","aria-label":description,"aria-pressed":"false"});
      const path=sv("path",{class:"bundle-line",d,stroke:g.supportCount?"#0b706b":"#687d8f",
        "stroke-width":g.supportCount?2.4:1.6,fill:"none","marker-end":"url(#arrow)"});
      const hit=sv("path",{d,stroke:"transparent","stroke-width":14,fill:"none","pointer-events":"stroke"});
      item.append(path,hit,sv("title",{},description));
      bindBundle(item,g);
      activate(item,()=>selectGroup(g)); svg.append(item);
    }
    for (const [key,p] of pos) {
      const n=ns.get(key);
      const colors={NODE_PROCESS:["#e4eef9","#25588a"],NODE_MEMFD:["#fff0d9","#a85c13"],NODE_FS_OBJECT:["#efe6f8","#6f4897"]};
      const [fill,stroke]=colors[n.type]||["#e9eff2","#526575"];
      const item=sv("g",{class:"node","aria-label":label(key)});
      item.append(sv("rect",{x:p.x-115,y:p.y-30,width:230,height:60,rx:8,fill,stroke,"stroke-width":1.5}),
        sv("text",{x:p.x,y:p.y-12,"text-anchor":"middle",class:"kind"},kind(n)),
        sv("text",{x:p.x,y:p.y+3,"text-anchor":"middle"},trim(name(n),29)),
        sv("text",{x:p.x,y:p.y+18,"text-anchor":"middle",class:"sub"},trim(identity(n),36)),
        sv("title",{},label(key)));
      activate(item,()=>selectNode(key)); svg.append(item);
    }
    if (previousBundle !== null && groups.has(previousBundle)) selectGroup(groups.get(previousBundle));
    else updateBundleHighlight();
  }
  function zoom(factor) {
    const [x,y,w,h]=view, nw=Math.max(bounds[2]*.15,Math.min(bounds[2]*4,w*factor));
    const nh=h*nw/w;
    view=[x+(w-nw)/2,y+(h-nh)/2,nw,nh]; applyView();
  }
  function matches(value, query) {
    const s=String(value).toLowerCase();
    return query.toLowerCase().trim().split(/\s+/).every(q=>s.includes(q));
  }
  function renderTimeline() {
    const scope=$("timeline-scope").value, type=$("timeline-type").value, q=$("timeline-search").value;
    const indices=scopeEdges(scope).filter(i => {
      const e=es[i];
      return (!type||e.type===type) && matches([label(e.src),label(e.dst),e.type,e.timestamp_ns,elapsed(e.timestamp_ns),e.record?.seq_num].join(" "),q);
    }).sort((a,b)=>rank.get(a)-rank.get(b));
    page("timeline",indices,"timeline-pages", rows=>{
      const body=$("timeline-rows"); body.replaceChildren();
      for(const i of rows){
        const e=es[i], tr=el("tr");
        for(const value of [elapsed(e.timestamp_ns),shortType(e.type)+(e.type==="EDGE_UNLINK"?" · "+e.status:""),
          label(e.src)+" → "+label(e.dst),e.record?.seq_num??"unavailable"]) tr.append(el("td",value));
        const td=el("td");td.append(button("Record",()=>{$("timeline-detail").textContent=jsonText(edgeDetails(i));}));tr.append(td);body.append(tr);
      }
    });
  }
  function renderEntities() {
    const filter=$("entity-kind").value,q=$("entity-search").value;
    const nodes=data.graph.nodes.filter(n=>(!filter||n.type===filter)&&matches([n.id,name(n),identity(n),n.start_time_ns,n.mnt_ns_id].join(" "),q));
    page("entity",nodes,"entity-pages", rows=>{
      const body=$("entity-rows");body.replaceChildren();
      for(const n of rows){
        const tr=el("tr");
        for(const value of [kind(n),name(n),identity(n),state(n)])tr.append(el("td",value));
        const td=el("td");td.append(button("Inspect",()=>{$("entity-detail").textContent=jsonText(nodeDetails(n));}),
          button("Graph",()=>openEntity(n)));tr.append(td);body.append(tr);
      }
    });
  }
  function init() {
    $("case-label").textContent=data.case_label;
    const q=data.quality;
    $("quality").textContent="Persistence verified · "+(q.telemetry_loss_free===true?"Zero reported instrumented losses":
      "Reported loss or unknown completeness ("+q.telemetry_capture_status+")");
    if(q.telemetry_loss_free!==true)$("quality").classList.add("loss");
    for(const [v,l] of [[q.records_verified,"Verified records"],[findings.length,"Investigative findings"],
      [data.focused.node_count+" / "+data.graph.node_count,"Focused / total nodes"],
      [data.focused.edge_count+" / "+data.graph.edge_count,"Focused / total edges"]]){
      const item=el("div",undefined,"metric");item.append(el("strong",v),el("span",l));$("metrics").append(item);
    }
    for(const [r,count] of Object.entries(data.rule_counts))option($("rule-filter"),r,ruleName(r)+" ("+count+")");
    for(const f of findings)option($("graph-finding"),f.id,f.id+" · "+ruleName(f.rule));
    for(const t of [...new Set(es.map(e=>e.type))].sort()){
      option($("graph-type"),t,shortType(t));option($("timeline-type"),t,shortType(t));
    }
    for(const t of [...new Set(data.graph.nodes.map(n=>n.type))].sort())option($("entity-kind"),t,t.replace(/^NODE_/,""));
    $("hashes").textContent=jsonText({source:data.source,quality:q,display_time_origin_ns:timeOrigin?.toString()??null});
    for(const b of document.querySelectorAll("[data-tab]"))b.addEventListener("click",()=>show(b.dataset.tab));
    $("rule-filter").addEventListener("change",()=>{pages.finding=0;renderFindings();});
    $("graph-finding").addEventListener("change",()=>{setFinding($("graph-finding").value);activeNode="";selection=[];clearSelection();draw();});
    for(const id of ["graph-mode","graph-type","direction"])$(id).addEventListener("change",draw);
    $("graph-reset").addEventListener("click",()=>{activeNode="";selection=[];$("graph-mode").value="focused";$("graph-type").value="";$("direction").value="";clearSelection();draw();});
    $("expand-node").addEventListener("click",()=>{if(activeNode){$("graph-mode").value="entity";$("graph-type").value="";$("direction").value="";draw();}});
    $("selection-timeline").addEventListener("click",()=>{$("timeline-scope").value=selection.length?"selection":"entity";$("timeline-search").value="";$("timeline-type").value="";pages.timeline=0;show("timeline");});
    for(const id of ["timeline-scope","timeline-type","timeline-search"])$(id).addEventListener(id.endsWith("search")?"input":"change",()=>{pages.timeline=0;renderTimeline();});
    for(const id of ["entity-kind","entity-search"])$(id).addEventListener(id.endsWith("search")?"input":"change",()=>{pages.entity=0;renderEntities();});
    $("zoom-in").addEventListener("click",()=>zoom(.8));$("zoom-out").addEventListener("click",()=>zoom(1.25));
    $("zoom-reset").addEventListener("click",()=>{view=bounds.slice();applyView();});
    const svg=$("network");
    svg.addEventListener("pointerdown",e=>{if(e.target===svg){drag=[e.clientX,e.clientY,...view];svg.setPointerCapture(e.pointerId);}});
    svg.addEventListener("pointermove",e=>{if(drag){const r=svg.getBoundingClientRect(),s=Math.max(view[2]/r.width,view[3]/r.height);view[0]=drag[2]-(e.clientX-drag[0])*s;view[1]=drag[3]-(e.clientY-drag[1])*s;applyView();}});
    for(const event of ["pointerup","pointercancel","lostpointercapture"])svg.addEventListener(event,()=>{drag=null;});
    renderFindings();
  }
  init();
})();
