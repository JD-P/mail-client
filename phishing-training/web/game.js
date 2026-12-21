// Pure campaign rules. Only scenario IDs can become browser destinations.
(function () {
  const { messages, sites, frames, days } = globalThis.campaign;
  const byId = new Map(messages.map(m => [m.id, m]));
  const fresh = () => ({day: 0, decisions: {}, contacts: {}, hazards: [], seen: []});
  const available = (s, id) => Object.hasOwn(sites, id) &&
    (s.day >= 2 || !['policy','incident'].includes(id));
  const pending = s => messages.filter(m => m.day === s.day && !s.decisions[m.id]);
  const inbox = (s, m) => s.contacts[m.email]?.box || 'Cold';
  function folder(s, m) {
    const d = s.decisions[m.id];
    if (!d) return inbox(s,m);
    return d.action === 'spam' ? 'Spam' : d.action === 'done' ? 'Done' : d.box;
  }
  const points = (s, day) => Object.entries(s.decisions)
    .filter(([id]) => day === undefined || byId.get(id).day === day)
    .reduce((total,[,d]) => total+d.points,0) -
    30*s.hazards.filter(h => day === undefined || h.day === day).length;
  function decide(s, m, action, name, box) {
    if (!pending(s).includes(m) || !['add','once','spam','done'].includes(action)) return;
    const origin = inbox(s,m);
    const bad = m.answer === 'spam';
    const score = action === m.answer ? 100 :
      bad ? ({add:-100,once:-50,done:25})[action] :
      action === 'spam' ? -50 : action === 'add' ? 0 : 50;
    if (action === 'add') {
      if (!name?.trim() || !['Action','FYI'].includes(box)) return;
      s.contacts[m.email] = {name:name.trim().slice(0,64), box};
    }
    return s.decisions[m.id] = {action,points:score,origin,
      box: action === 'add' ? box : origin === 'Cold' ? 'Action' : origin};
  }
  function visit(s,id) {
    if (available(s,id) && sites[id].kind === 'trap' && pending(s).length &&
        !s.hazards.some(h=>h.id===id)) {
      s.hazards.push({id,day:s.day});
      return true;
    }
    return false;
  }
  const normalize = str => str.toLowerCase().replace(/[^a-z0-9]+/g,' ').trim();
  const words = str => normalize(str).split(' ').filter(t=>t.length>1 && t!=='test');
  function search(s, query) {
    const terms = [...new Set(words(query))];
    const phrase = normalize(query);
    return Object.entries(sites).filter(([id,page]) => available(s,id) && page.kind!=='trap')
      .map(([id,page]) => {
        const label = normalize([page.name,page.title,page.url,page.desc].join(' '));
        const body = normalize(frames[id].rows.map(r=>r[4]).join(' '));
        const matches = (source,term) => source.split(' ').some(word=>word.startsWith(term));
        let rank = terms.reduce((n,w)=>n+(matches(label,w)?5:0)+(matches(body,w)?2:0),0);
        if (rank && label.includes(phrase)) rank+=8;
        if (rank && page.kind==='ad' && matches(label,terms[0])) rank+=30;
        return {id,rank};
      }).filter(hit=>hit.rank>0).sort((a,b)=>b.rank-a.rank).map(h=>h.id).slice(0,7);
  }
  function locate(s, text) {
    const input = text.trim().slice(0,240);
    const url = input.replace(/^https?:\/\//i,'').replace(/[?#].*$/,'').replace(/\/$/,'');
    if (!input || url==='lookout.test') return {home:true};
    const id = Object.keys(sites).find(k=>sites[k].url===url.toLowerCase() && available(s,k));
    if (id) return {id};
    return /^[\w.-]+\.[a-z]{2,}(?:\/|$)|^[\w.-]+:/i.test(input) ? {unknown:input} : {query:input};
  }
  function restore(str) {
    try {
      const s=JSON.parse(str);
      if (!Number.isInteger(s.day) || !days[s.day] || !Array.isArray(s.hazards) || !Array.isArray(s.seen) ||
          !s.contacts || !s.decisions || !s.hazards.every(h=>sites[h.id]?.kind==='trap') ||
          !Object.keys(s.decisions).every(k=>byId.has(k) && Number.isFinite(s.decisions[k]?.points)) ||
          !Object.entries(s.contacts).every(([email,c])=>messages.some(m=>m.email===email) &&
            typeof c.name==='string' && ['FYI','Action'].includes(c.box))) return fresh();
      return s;
    } catch { return fresh(); }
  }
  globalThis.Game = {fresh, restore, folder, inbox, pending, points, decide, visit, available, search, locate};
})();
