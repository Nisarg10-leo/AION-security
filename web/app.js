(function(){
  const $ = id => document.getElementById(id);
  const data = window.VERITAS_MOCK_DATA;
  const statusEl = $("decision-status");
  const evidenceRoot = $("evidence-list");
  const historyRoot = $("history-list");
  const replayButton = $("replay-button");
  const resetButton = $("reset-button");

  function addEvidence(item, snapshot){
    const row=document.createElement("article"); row.className="evidence-item";
    const icon=document.createElement("span"); icon.className="evidence-icon"; icon.textContent="≋";
    const body=document.createElement("div");
    const title=document.createElement("strong"); title.textContent=item.title;
    const detail=document.createElement("p"); detail.textContent=item.detail;
    const source=document.createElement("small"); source.textContent="Source · "+item.source;
    body.append(title,detail,source);
    const tag=document.createElement("span"); tag.className="evidence-tag";
    tag.textContent=item.id===data.decision.assumptionId ? snapshot.assumptionStatus : "FIXTURE INPUT";
    row.append(icon,body,tag); evidenceRoot.append(row);
  }
  function renderHistory(key){
    historyRoot.replaceChildren();
    const rows=[{title:"T1 · Decision recorded",time:"01 Dec 2026 · 09:00 UTC",state:"MITIGATED UNDER POLICY",review:false}];
    if(key==="t2") rows.push({title:"T2 · Mock reassessment",time:"10 Dec 2026 · 14:30 UTC",state:"REVIEW REQUIRED",review:true});
    for(const item of rows){
      const row=document.createElement("div"); row.className="history-row";
      const dot=document.createElement("span"); dot.className="history-dot"+(item.review?" review":"");
      const text=document.createElement("div"); const title=document.createElement("strong"); title.textContent=item.title;
      const time=document.createElement("small"); time.textContent=item.time; text.append(title,time);
      const state=document.createElement("span"); state.className="history-state"+(item.review?" review":""); state.textContent=item.state;
      row.append(dot,text,state); historyRoot.append(row);
    }
  }
  function renderTimeline(key){
    $("step-t1").className="timeline-step active";
    $("step-t2").className="timeline-step future";
    if(key==="t2"){$("step-t1").className="timeline-step active";$("step-t2").className="timeline-step current";}
  }
  async function render(){
    const snapshot=await window.VeritasMockApi.getSnapshot();
    const t2=snapshot.key==="t2";
    statusEl.textContent=t2?"REVIEW REQUIRED":"MITIGATED UNDER POLICY";
    statusEl.className="status-pill "+(t2?"review":"supported");
    $("decision-summary").textContent=snapshot.summary;
    $("assumption-value").textContent=t2?"WAF rule is inactive":"WAF rule is active";
    $("assumption-state").textContent=snapshot.assumptionStatus;
    $("control-state").textContent=snapshot.controlStatus;
    $("control-state").className=t2?"inactive":"";
    $("state-note").textContent=snapshot.stateNote;
    $("current-time").textContent=t2?"CURRENT VIEW · T2":"CURRENT VIEW · T1";
    $("snapshot-indicator").textContent=t2?"T2":"T1";
    $("event-note").textContent=snapshot.eventNote;
    $("kpi-decision").textContent=t2?"T2 REVIEW REQUIRED":"T1 SUPPORTED";
    $("kpi-decision-foot").textContent=t2?"Mock event replayed":"No event replayed";
    $("review-callout").hidden=!t2;
    $("review-callout").querySelector("p").textContent=snapshot.reviewReason||"";
    replayButton.disabled=t2;
    replayButton.innerHTML=t2?"T2 event replayed <span aria-hidden="true">✓</span>":"Replay T2 event <span aria-hidden="true">→</span>";
    evidenceRoot.replaceChildren(); data.evidence.forEach(item=>addEvidence(item,snapshot));
    renderHistory(snapshot.key); renderTimeline(snapshot.key);
  }
  replayButton.addEventListener("click",async()=>{replayButton.disabled=true;await window.VeritasMockApi.replayEvent(data.eventId);await render();});
  resetButton.addEventListener("click",async()=>{await window.VeritasMockApi.reset();await render();});
  render();
})();
