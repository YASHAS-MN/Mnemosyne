function verifyViewer(source, html) {
  function assert(ok, message) { if (!ok) throw Error(message); }
  class Element {
    constructor(tag="div") {
      this.tagName=tag.toUpperCase(); this.children=[]; this.dataset={}; this.attrs={}; this.events={};
      this.value=""; this.hidden=false; this.disabled=false; this.textContent="";
      this.classes=new Set(); this.classList={add:k=>this.classes.add(k),
        toggle:(k,b)=>b?this.classes.add(k):this.classes.delete(k)};
    }
    append(...items){this.children.push(...items);}
    replaceChildren(...items){this.children=items;}
    setAttribute(k,v){this.attrs[k]=String(v);}
    getAttribute(k){return this.attrs[k]??null;}
    addEventListener(k,f){(this.events[k]??=[]).push(f);}
    fire(k){for(const f of this.events[k]||[])f({target:this});}
  }
  const ids=new Map([...html.matchAll(/\bid="([^"]+)"/g)].map(m=>[m[1],new Element()]));
  const get=id=>{assert(ids.has(id),"missing id "+id);return ids.get(id);};
  const tabs=[...html.matchAll(/data-tab="([^"]+)"/g)].map(m=>{const b=new Element("button");b.dataset.tab=m[1];return b;});
  for(const [id,value] of [["graph-mode","focused"],["timeline-scope","focused"]])get(id).value=value;
  const origin=9007199254740993000n;
  const nodes=[
    {id:"parent",type:"NODE_PROCESS",pid:"1",comm:"parent",start_time_ns:String(origin-1234000n)},
    {id:"child",type:"NODE_PROCESS",pid:"2",comm:"child",start_time_ns:String(origin+1000n)},
    {id:"mem",type:"NODE_MEMFD",object_token:"14",name:"payload"}
  ];
  const types=["EDGE_MEMFD_CREATE","EDGE_MEMFD_WRITE","EDGE_FD_INSTALLED","EDGE_FD_CLOSED","EDGE_MEMFD_EXEC_ATTEMPT","EDGE_MEMFD_EXEC_SUCCESS","EDGE_FD_INSTALLED","EDGE_FORK"];
  const edges=types.map((type,i)=>({type,src:i===7?"parent":i>=4?"child":"parent",
    dst:i===7?"child":"mem",timestamp_ns:String(origin+[0n,125n,2500n,1000000n,1234000n,2345678000n,61000000000n,3600000000000n][i]),record:{seq_num:String(i),byte_offset:String(64+i*696),event_type:"19"}}));
  const payload={case_label:"fixture",quality:{records_verified:"8",telemetry_loss_free:true},source:{},
    graph:{nodes,edges,node_count:"3",edge_count:"8"},focused:{edges:edges.map((e,i)=>({...e,source_edge_index:String(i)})),node_count:"3",edge_count:"8"},
    findings:[{id:"F000001",rule:"memfd_execution_observed",description:"Observed",actor:"child",object:"mem",
      support_edge_indices:["4","5"],context_edge_indices:["0","1","2","3","6","7"],support_records:[edges[4].record,edges[5].record],uncertainty:[]}],
    rule_counts:{memfd_execution_observed:"1"}};
  get("report-data").textContent=JSON.stringify(payload);
  const document={getElementById:get,createElement:tag=>new Element(tag),createElementNS:(_,tag)=>new Element(tag),
    querySelectorAll:q=>{
      if(q==="[data-tab]")return tabs;
      if(q==="[data-bundle]")return get("network").children.filter(e=>e.getAttribute("data-bundle")!==null);
      throw Error("unexpected selector "+q);
    }};
  new Function("document",source)(document);
  tabs.find(t=>t.dataset.tab==="graph").fire("click");
  const arrows=()=>get("network").children.filter(e=>e.attrs.class==="relation");
  assert(!ids.has("relationship-list"),"crowded list removed");
  assert(arrows().length===3,"one bundle per directed pair");
  assert(arrows().every(a=>a.children.every(c=>c.tagName!=="TEXT")),"no overlapping edge text");
  assert(get("graph-note").textContent.includes("8/8"),"all matching edges preserved");
  assert(get("selection-events").children.length===0,"initial inspector empty");
  const chosen=arrows().find(a=>a.attrs["aria-label"].includes("Memfd exec success"));
  assert(chosen,"execution annotation retained");
  chosen.fire("pointerenter");
  assert(chosen.classes.has("bundle-highlight"),"hover highlights correct arrow");
  chosen.fire("click");
  chosen.fire("pointerleave");
  assert(chosen.classes.has("bundle-highlight")&&chosen.attrs["aria-pressed"]==="true","clicked SVG arrow stays selected");
  assert(get("selection-title").textContent==="Selected relationship","click populates inspector");
  const events=get("selection-events").children[1].children.slice(1);
  assert(events.length===3,"only selected bundle events shown");
  assert(events[0].children[1].textContent==="+1.234 ms · record 4","exact BigInt elapsed milliseconds");
  assert(events[1].children[1].textContent==="+2.345 s · record 5","seconds formatted");
  assert(events[2].children[1].textContent==="+1.016 min · record 6","minutes formatted");
  const detail=JSON.parse(get("selection-detail").textContent);
  assert(detail.count==="3"&&detail.supporting_count==="2","bundle multiplicity and support");
  assert(detail.edges.map(e=>e.record.seq_num).join(",")==="4,5,6","all source refs preserved in order");
  assert(detail.edges[0].timestamp_ns===String(origin+1234000n),"exact raw nanoseconds preserved");
  get("selection-timeline").fire("click");
  assert(get("timeline-rows").children.length===3,"bundle timeline includes all records");
  assert(get("timeline-rows").children[0].children[0].textContent==="+1.234 ms","timeline uses same origin");
  tabs.find(t=>t.dataset.tab==="graph").fire("click");
  assert(get("selection-events").children[1].children.length===4,"selection retained after tab navigation");
  get("graph-type").value="EDGE_MEMFD_EXEC_SUCCESS";get("graph-type").fire("change");
  assert(arrows().length===1&&get("graph-note").textContent.includes("1/1"),"edge-type filter before bundling");
  assert(JSON.parse(get("selection-detail").textContent).edges.length===1,"filtered inspector updated");
  get("graph-reset").fire("click");
  assert(arrows().length===3&&get("graph-note").textContent.includes("8/8"),"reset restores all");
  assert(get("selection-events").children.length===0&&get("selection-raw").hidden,"reset clears details");
  const parent=arrows().find(a=>a.attrs["aria-label"].includes("Create memfd"));
  parent.fire("click");
  assert(get("selection-events").children[0].children[0].children[1].textContent.includes("−1.234 ms"),"negative process start relative to origin");
  assert(get("selection-events").children[1].children[1].children[1].textContent==="0 s · record 0","first edge is zero");
  assert(get("selection-events").children[1].children[2].children[1].textContent==="+125 ns · record 1","small intervals remain distinguishable");
  assert(get("selection-events").children[1].children[3].children[1].textContent==="+2.5 µs · record 2","microseconds formatted");
  assert(!chosen.classes.has("bundle-highlight")||!arrows().includes(chosen),"previous selection not retained");
  return "PASS: direct SVG click, selection-only inspector, stable elapsed time, exact raw records, timeline, filtering and reset";
}

// Optional development regression: node tests1.0/inference/test_viewer_bundles.js
const fs = require("node:fs");
const path = require("node:path");
const root = path.resolve(__dirname, "../..");
console.log(verifyViewer(fs.readFileSync(path.join(root,"tools/report_assets/viewer.js"),"utf8"), fs.readFileSync(path.join(root,"tools/report_assets/report.html"),"utf8")));
