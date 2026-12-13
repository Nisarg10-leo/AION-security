/*
 * P5-only adapter stub. This returns preconfigured fixture snapshots.
 * Replace this module with the real D002/D003 API adapter when supplied.
 * It performs no risk reasoning and makes no network or graph calls.
 */
(function(){
  const clone = value => JSON.parse(JSON.stringify(value));
  let current = "t1";
  window.VeritasMockApi = {
    async getSnapshot(){ return clone({key:current, ...window.VERITAS_MOCK_DATA.snapshots[current]}); },
    async replayEvent(eventId){
      if(eventId !== window.VERITAS_MOCK_DATA.eventId) throw new Error("Unknown mock event.");
      current = "t2";
      return this.getSnapshot();
    },
    async reset(){ current = "t1"; return this.getSnapshot(); }
  };
})();
