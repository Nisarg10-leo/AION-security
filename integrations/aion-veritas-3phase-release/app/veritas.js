"use strict";

const byId = (id) => document.getElementById(id);
const node = (tag, value) => {
  const el = document.createElement(tag);
  if (value != null) el.textContent = String(value);
  return el;
};
let decisions = [], revision = 0;
const buttons = Array.from(document.querySelectorAll("button"));
function rows(headers, data) {
  const wrap=node("div"); wrap.className="table-scroll";
  const table=node("table"), thead=node("thead"), body=node("tbody"), head=node("tr");
  headers.forEach((item) => { const cell=node("th",item); cell.scope="col"; head.append(cell); });
  thead.append(head);
  data.forEach((item) => {
    const tr=node("tr"); item.forEach((value) => tr.append(node("td",value))); body.append(tr);
  });
  table.append(thead,body); wrap.append(table);
  return wrap;
}
async function api(path, post=false) {
  const result=await fetch(path, {method:post?"POST":"GET"});
  if (!result.ok) throw new Error("The runtime returned HTTP " + result.status + ".");
  return result.json();
}
async function action(status, perform) {
  const position=++revision;
  byId("status").textContent=status;
  buttons.forEach((el)=>el.disabled=true);
  try {
    await perform();
    if (position===revision) byId("status").textContent="";
  } catch (err) {
    if (position===revision) byId("status").textContent=err.message;
  } finally {
    if (position===revision) buttons.forEach((el)=>el.disabled=false);
  }
}
const friendly = (status) => String(status).replaceAll("_"," ");
function showDecisions(entries, stage, control, delta) {
  decisions=entries;
  byId("stage").textContent=stage;
  byId("control").textContent=control;
  byId("svg-control").textContent=control;
  byId("delta").textContent=delta;
  byId("broken").textContent=entries.filter((item)=>item.status==="REVIEW_REQUIRED").length;
  entries.forEach((item,index)=>{
    byId("svg-"+(index+1)).textContent=friendly(item.status);
    document.querySelector('[data-decision="'+item.id+'"]').classList.toggle("attention",item.status==="REVIEW_REQUIRED");
  });
  byId("decision-detail").textContent="Select a decision to inspect its Core record.";
}
document.querySelectorAll("[data-decision]").forEach((element)=>{
  const inspect=()=>{
    const match=decisions.find((value)=>value.id===element.dataset.decision);
    if (match) byId("decision-detail").textContent=match.core_id+" · "+friendly(match.status)+(match.reason?" · "+match.reason:"");
  };
  element.addEventListener("click",inspect);
  element.addEventListener("keydown",(event)=>{if(event.key==="Enter"||event.key===" "){event.preventDefault();inspect();}});
});
async function initial() {
  const response=await api("/api/phase3/initial");
  showDecisions(response.decisions,"T1 · Accepted","Supported","0");
  byId("guardrail").hidden=true;
  for (const id of ["proposal-rows","patch-rows","option-rows","lifecycle-result"]) byId(id).replaceChildren();
  byId("provider").textContent="Run the proposal gate to inspect structural, scope and provenance checks.";
}
byId("simulate").onclick=()=>action("Evaluating the isolated Core control fixture…",async ()=>{
  const result=await api("/api/phase3/control-test",true);
  showDecisions(result.decisions.map((item)=>({...item,status:item.after})),"T2 · What-if","Ineffective",result.new_advisories);
  const alert=byId("guardrail");
  alert.textContent=result.gate.status+" · "+(result.gate.guardrail?.reason??"No guardrail details returned.");
  alert.hidden=false;
  byId("assurance").scrollIntoView({behavior:"smooth",block:"start"});
});
byId("review").onclick=()=>action("Checking quarantined proposal structures and evidence…",async ()=>{
  const result=(await api("/api/phase2/review",true)).results;
  const active=result.eligible_for_review.proposal?.proposedBy;
  byId("provider").textContent=(active==="gemini"?"Gemini returned a defensive proposal.":"Deterministic offline proposals.")+" All candidates remain quarantined.";
  const labels={invented:"Invented advisory",isolated:"Isolated service",control:"Review control",eligible_for_review:"Recognized source"};
  byId("proposal-rows").replaceChildren(rows(["Case","Outcome"],Object.entries(result).map(([key,value])=>[labels[key],friendly(value.status)])));
  byId("quarantine").scrollIntoView({behavior:"smooth",block:"start"});
});
byId("patch").onclick=()=>action("Checking the staged patch records…",async ()=>{
  const result=await api("/api/phase3/patch-review");
  byId("patch-rows").replaceChildren(rows(["Staged case","Open advisories","Review"],result.rows.map((item)=>[friendly(item.case),item.open_advisories.join(", "),friendly(item.status)])));
  byId("patches").scrollIntoView({behavior:"smooth",block:"start"});
});
byId("lifecycle").onclick=()=>action("Recomputing the PREVENT guardrail lifecycle…",async ()=>{
  const result=await api("/api/phase3/guardrails");
  byId("lifecycle-result").replaceChildren(rows(["Cutoff","Evidence condition","Guardrail"],result.rows.map((item)=>[item.cutoff,item.label,friendly(item.status)])));
});
byId("optimize").onclick=()=>action("Evaluating evidenced options…",async ()=>{
  const budget=byId("budget");
  const value=Number(budget.value);
  if (!budget.value || !budget.checkValidity() || !Number.isInteger(value)) throw new Error("Enter a whole number between 0 and 240.");
  const result=await api("/api/phase3/mitigation?max_downtime_min="+value);
  const best=result.recommended;
  byId("option-rows").replaceChildren(
    node("p",best ? best.options.join(", ")+" · "+best.cost_units+" cost units · "+best.downtime_minutes+" modeled minutes"
      : friendly(result.status)+" at "+value+" minutes."),
    rows(["Option","Cost","Minutes","Evidence"],result.candidate_options.map((item)=>[item.id.split(":").at(-1),item.cost_units,item.downtime_minutes,friendly(item.status)]))
  );
});
byId("reset").onclick=()=>action("Restoring the T1 reference view…",initial);
action("Loading the accepted decision and inventory snapshots…",async ()=>{
  const [observed]=await Promise.all([api("/api/phase1"),initial()]);
  byId("connect").textContent=observed.graph.state==="LIVE_NEO4J"?"Core + Neo4j":"Core · graph offline";
  byId("inventory-meta").textContent="SHACL "+friendly(observed.shape_status)+" · SHA-256 "+observed.snapshot_sha256.slice(0,12)+" · "+friendly(observed.graph.state);
  byId("inventory-rows").replaceChildren(rows(["Package","Version","Advisory"],observed.matches.map((m)=>[m.package,m.version,m.advisory])));
});
