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
    addEventListener(k,f){(this.events[k]??=[]).push(f);}
    fire(k){for(const f of this.events[k]||[])f({target:this});}
  }
  const ids=new Map([...html.matchAll(/\bid="([^"]+)"/g)].map(m=>[m[1],new Element()]));
  const get=id=>{assert(ids.has(id),"missing id "+id);return ids.get(id);};
  const tabs=[...html.matchAll(/data-tab="([^"]+)"/g)].map(m=>{const b=new Element("button");b.dataset.tab=m[1];return b;});
  for(const [id,value] of [["graph-mode","focused"],["timeline-scope","focused"]])get(id).value=value;
  const nodes=[
    {id:"parent",type:"NODE_PROCESS",pid:"1",comm:"parent",start_time_ns:"100"},
    {id:"child",type:"NODE_PROCESS",pid:"2",comm:"child",start_time_ns:"200"},
    {id:"mem",type:"NODE_MEMFD",object_token:"14",name:"payload"}
  ];
  const types=["EDGE_MEMFD_CREATE","EDGE_MEMFD_WRITE","EDGE_FD_INSTALLED","EDGE_FD_CLOSED","EDGE_MEMFD_EXEC_ATTEMPT","EDGE_MEMFD_EXEC_SUCCESS","EDGE_FD_INSTALLED","EDGE_FORK"];
  const edges=types.map((type,i)=>({type,src:i===7?"parent":i>=4?"child":"parent",
    dst:i===7?"child":"mem",timestamp_ns:String(100+i),record:{seq_num:String(i),byte_offset:String(64+i*696),event_type:"19"}}));
  const payload={case_label:"fixture",quality:{records_verified:"8",telemetry_loss_free:true},source:{},
    graph:{nodes,edges,node_count:"3",edge_count:"8"},focused:{edges:edges.map((e,i)=>({...e,source_edge_index:String(i)})),node_count:"3",edge_count:"8"},
    findings:[{id:"F000001",rule:"memfd_execution_observed",description:"Observed",actor:"child",object:"mem",
      support_edge_indices:["4","5"],context_edge_indices:["0","1","2","3","6","7"],support_records:[edges[4].record,edges[5].record],uncertainty:[]}],
    rule_counts:{memfd_execution_observed:"1"}};
  get("report-data").textContent=JSON.stringify(payload);
  const document={getElementById:get,createElement:tag=>new Element(tag),createElementNS:(_,tag)=>new Element(tag),
    querySelectorAll:q=>{
      if(q==="[data-tab]")return tabs;
      if(q==="[data-bundle]")return [...get("network").children,...get("relationship-list").children].filter(e=>e.dataset.bundle!==undefined);
      throw Error("unexpected selector "+q);
    }};
  new Function("document",source)(document);
  tabs.find(t=>t.dataset.tab==="graph").fire("click");
  const arrows=()=>get("network").children.filter(e=>e.attrs.class==="relation");
  const rows=()=>get("relationship-list").children;
  assert(arrows().length===3&&rows().length===3,"one bundle per directed pair");
  assert(arrows().every(a=>a.children.every(c=>c.tagName!=="TEXT")),"no overlapping edge text");
  assert(get("graph-note").textContent.includes("8/8"),"all matching edges preserved");
  const chosen=rows().find(r=>r.children[1].textContent.includes("Memfd exec success"));
  assert(chosen,"execution annotation retained");
  assert(chosen.children[1].textContent.includes("Exec attempt"),"different types bundled");
  chosen.fire("pointerenter");
  assert(arrows().find(a=>a.dataset.bundle===chosen.dataset.bundle).classes.has("bundle-highlight"),"hover highlights correct arrow");
  chosen.fire("click");
  const detail=JSON.parse(get("selection-detail").textContent);
  assert(detail.count==="3"&&detail.supporting_count==="2","bundle multiplicity and support");
  assert(detail.edges.map(e=>e.record.seq_num).join(",")==="4,5,6","all source refs preserved in order");
  get("selection-timeline").fire("click");
  assert(get("timeline-rows").children.length===3,"bundle timeline includes all records");
  tabs.find(t=>t.dataset.tab==="graph").fire("click");
  get("graph-type").value="EDGE_MEMFD_EXEC_SUCCESS";get("graph-type").fire("change");
  assert(arrows().length===1&&get("graph-note").textContent.includes("1/1"),"edge-type filter before bundling");
  assert(!rows()[0].children[1].textContent.includes("Exec attempt"),"filter excludes other annotations");
  get("graph-reset").fire("click");
  assert(arrows().length===3&&get("graph-note").textContent.includes("8/8"),"reset restores all");
  return "PASS: directed bundles, no canvas labels, annotation counts, highlight, raw records, timeline and filters";
}

// Optional development regression: node tests1.0/inference/test_viewer_bundles.js
const fs = require("node:fs");
const path = require("node:path");
const root = path.resolve(__dirname, "../..");
console.log(verifyViewer(fs.readFileSync(path.join(root,"tools/report_assets/viewer.js"),"utf8"), fs.readFileSync(path.join(root,"tools/report_assets/report.html"),"utf8")));
