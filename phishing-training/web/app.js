'use strict';
const {messages, days, sites, frames} = window.campaign;
const $ = id => document.getElementById(id);
const esc = s => String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
const icon = name => '<svg class="ico" aria-hidden="true"><use href="#i-'+name+'"/></svg>';
function button(action, symbol, label, hint, cls='', attrs='') {
  return '<button type="button" data-go="'+esc(action)+'" class="'+cls+'" '+
    (hint ? 'title="'+esc(hint)+'" aria-label="'+esc(hint)+'" ' : '')+attrs+'>'+
    (symbol ? icon(symbol) : '')+(label ? '<span>'+esc(label)+'</span>':'')+'</button>';
}
const key = 'lizard.trust-issues.1';
let state = Game.fresh(), sound=false, saved=true;
try {
  state = Game.restore(localStorage.getItem(key));
  sound = localStorage.getItem(key+'.sound') === 'on';
} catch { saved=false; }
function save() {
  try {
    localStorage.setItem(key, JSON.stringify(state));
    localStorage.setItem(key+'.sound',sound?'on':'off');
  } catch { saved=false; }
}
let ctx;
function chirp(good=true) {
  if (!sound || !window.AudioContext) return;
  ctx ||= new AudioContext();
  if (ctx.state==='suspended') ctx.resume();
  (good?[523,784]:[330,220]).forEach((f,i)=>{
    const osc=ctx.createOscillator(), gain=ctx.createGain(), t=ctx.currentTime+i*0.1;
    osc.type='square';
    osc.frequency.value=f;
    gain.gain.setValueAtTime(0.035,t);
    gain.gain.exponentialRampToValueAtTime(0.0001,t+0.15);
    osc.connect(gain).connect(ctx.destination);
    osc.start(t);osc.stop(t+0.15);
  });
}
let timer;
function toast(text,good=true) {
  clearTimeout(timer);
  $('toast').className=good?'':'negative';
  $('toast').textContent=text;
  $('toast').hidden=false;
  timer=setTimeout(()=>$('toast').hidden=true,3000);
}
const signed = n => (n>0?'+':'')+n;
const workflows = {Action:['zap','#fa5966'],FYI:['info','#fb923c'],Cold:['snowflake','#4998ff'],
  Spam:['ban','#c38afb'],Done:['check','#43cf9a']};
const labels = {add:'Add contact',once:'Trust once',done:'Done',spam:'Report spam'};
const pending = ()=>Game.pending(state);
const finished = ()=>!pending().length;
const finalDay = ()=>state.day===days.length-1;
const modal = $('modal');
let current, box, filter='', mobilePane='mail', maximized='', revealed=new Set(), copied='';
let trail=[{home:true}], cursor=0;
const narrow=matchMedia('(max-width: 940px)');
const nameFor = m => state.contacts[m.email]?.name || m.name;
const host = m => m.email.split('@')[1];
function select(m) {
  current=m;
  if(m && !state.seen.includes(m.id)) state.seen.push(m.id);
  save();
}
function startDay() {
  filter='';
  const first=pending()[0] || messages.find(m=>m.day===state.day);
  box=Game.folder(state,first);
  select(first);
  setPane('mail');
  draw();
  if (finished()) report();
}
function setPane(which, showList=false) {
  mobilePane=which;
  $('windows').className='show-'+which+(showList?' listing':'')+
    (maximized?' wide-'+maximized:'');
  $('rail').classList.remove('drawer');
  $('switch').innerHTML=button('show:mail','mail','Mail',null,which==='mail'?'on':'')+
    '<span id="mobile-progress">Day '+(state.day+1)+' · '+(5-pending().length)+'/5</span>'+
    button('show:browser','globe','Browser',null,which==='browser'?'on':'');
}
function hud() {
  const count=messages.filter(m=>m.day===state.day).length, n=count-pending().length;
  $('hud').innerHTML='<div class="brand">'+sprite('mail')+'<h1>Trust Issues</h1></div>'+
    '<div class="shift"><button data-go="notes" title="Read today’s briefing">'+icon('calendar-days')+
    '<b>Day '+(state.day+1)+'</b><span>'+days[state.day][1]+'</span></button>'+
    '<div class="progress" aria-label="'+n+' of '+count+' reviewed">'+
    '<div>'+Array.from({length:count},(_,i)=>'<i class="'+(i<n?'lit':'')+'"></i>').join('')+
    '</div><span>'+n+' / '+count+' <em>reviewed</em></span></div></div>'+
    '<div class="hud-right"><button class="score" data-go="log" title="Review your score">'+sprite('star')+
    Game.points(state)+' <span>pts</span></button>'+
    button('how','circle-help','How to play','How to play','help')+
    button('sound',sound?'volume-2':'volume-x','',sound?'Mute sounds':'Enable sounds','round')+
    button('reset','rotate-ccw','','Restart game','round')+'</div>';
  $('foot').innerHTML=button('notes','notebook-text','Studio notes','Read the briefing and open the studio directory')+
    '<span>'+ (finished()?'Shift complete. Review your decisions to continue.':[
      'Check unfamiliar senders in the browser before adding them to Contacts.',
      'Contacts arrive in a warm inbox. Check every request, even from a familiar face.',
      'Check today’s incident log before trusting changes to payment details.'
    ][state.day])+'</span>'+
    button('log',finished()?'arrow-right':'history',finished()?'Shift report':'Decision log',null,finished()?'next':'');
}
function bars() {
  const resize = id=>button('size:'+id,maximized===id?'minimize-2':'maximize-2','',
    maximized===id?'Restore split view':'Expand '+(id==='mail'?'mail':'browser'),'resize');
  $('mailbar').innerHTML=button('menu','menu','','Mailboxes','compact')+
    '<img src="assets/lizard-gecko.png" alt=""><strong>Lizard Mail</strong>'+
    button('contacts','contact-round','Contacts','Open address book','compact contacts')+resize('mail');
  $('webbar').innerHTML=icon('globe')+'<strong>Browser</strong>'+
    '<small title="All pages in this game are fictional and local">Simulated web</small>'+resize('browser');
}
function rail() {
  $('rail').innerHTML='<h3>Workflows</h3>'+Object.entries(workflows).map(([id,[ico,color]])=>{
    const n=messages.filter(m=>m.day<=state.day && Game.folder(state,m)===id).length;
    return '<button class="folder '+(box===id?'chosen':'')+'" style="--tint:'+color+'" data-go="box:'+id+'">'+
      icon(ico)+id+'<b>'+n+'</b></button>';
  }).join('')+'<hr>'+ button('contacts','contact-round','Contacts','Address book')+
    '<div class="rail-bottom">'+button('notes','notebook-text','Briefing','Read today’s briefing')+
    button('log','history','Log','Review your decisions')+'</div>';
}
function rows() {
  return messages.filter(m=>m.day<=state.day && Game.folder(state,m)===box &&
    [nameFor(m),m.email,m.name,m.subject,...m.body].join(' ').toLowerCase().includes(filter.toLowerCase().trim()))
    .sort((a,b)=>Number(!!state.decisions[a.id])-Number(!!state.decisions[b.id]) || b.day-a.day);
}
function mailList() {
  $('list').innerHTML='<div class="listtop"><h2>'+box+(['Cold','Action','FYI'].includes(box)?' inbox':'')+'</h2>'+
    '<label class="filter">'+icon('search')+'<input id="filter" type="search" autocomplete="off" placeholder="Search mail" aria-label="Search this mailbox" value="'+esc(filter)+'"></label></div><div id="rows"></div>';
  listRows();
}
function listRows() {
  $('rows').innerHTML=rows().map(m=>{
    const selected=m===current, reviewed=state.decisions[m.id];
    return '<button data-go="read:'+m.id+'" class="mailrow '+(selected?'selected':'')+'" aria-current="'+selected+'">'+
      '<span class="byline"><b>'+esc(nameFor(m))+'</b><time>'+(m.day===state.day?m.time:'Jun '+(8+m.day))+'</time></span>'+
      '<span class="subject">'+esc(m.subject)+'</span><span class="snippet">'+esc(m.body[1])+'</span>'+
      (reviewed?icon('check'):!state.seen.includes(m.id)?'<i></i>':'')+'</button>';
  }).join('') || '<p class="empty">'+(filter?'No matching messages.':'No messages here.')+'</p>';
}
// Lizard's selection boxes and links are positioned in the same coordinate space as the PNG.
function frame(id) {
  const {width,height,rows,links}=frames[id];
  const text=rows.map(([x,y,w,h,line])=>'<text x="'+x+'" y="'+(y+h*0.8)+'" textLength="'+w+
    '" lengthAdjust="spacingAndGlyphs" font-size="'+(h*0.87)+'">'+esc(line)+'</text>').join('\n');
  return '<div class="frame" style="aspect-ratio:'+width+'/'+height+'"><img alt="" draggable="false" src="frames/'+id+'.png">'+
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 '+width+' '+height+'">'+text+'</svg>'+
    links.map(([target,rects])=>rects.map(([x,y,w,h],i)=>
      '<button data-go="page:'+target+'" aria-label="'+esc(sites[target].title)+'" '+(i?'tabindex="-1"':'')+
      ' style="left:'+100*x/width+'%;top:'+100*y/height+'%;width:'+100*w/width+'%;height:'+100*h/height+'%"></button>').join('')).join('')+'</div>';
}
function badge(m) {
  const [ico,txt]={pass:['shield-check','Signed by '+host(m)],unsigned:['shield-question-mark','Unsigned message'],
    provider:['shield','Provider reports signature'],failed:['shield-x','Signature failed']}[m.signature];
  return button('security',ico,txt,'Inspect signature and sender details','badge '+m.signature);
}
function address(m) {
  if (!m.link) return '';
  const url='https://'+sites[m.link].url;
  const canOpen=!['Cold','Spam'].includes(box) && m.signature==='pass';
  return '<div class="address"><h4>'+icon('link')+'Message link</h4><div>'+
    (canOpen?button('open-link',null,url,'Inspect link before opening'):'<span>'+esc(url)+'</span>')+
    button('copy','copy','','Copy address','copy')+'</div><small>'+
    (canOpen?'Opens in the simulated browser.':'Copy only. Paste into the browser to investigate.')+'</small></div>';
}
function reader() {
  const m=current, complete=finished();
  const back=button('list','chevron-left',box+' inbox',null,'back-list');
  if (!m) {
    $('reader').innerHTML=back+'<div class="blank">'+icon(complete?'check-check':'mail-open')+
      '<h2>'+(complete?'Shift complete':'No messages here')+'</h2>'+continueButton()+'</div>';
    return;
  }
  const d=state.decisions[m.id], restricted=m.signature==='failed'&&!revealed.has(m.id);
  const notice=m.finding?'<button class="warning" data-go="security">'+icon('triangle-alert')+
    '<span>'+esc(m.finding)+'</span>'+icon('chevron-right')+'</button>':'';
  const warm=box==='Action'||box==='FYI';
  const read='<div class="body"><div class="normal">'+frame(m.id+'410')+'</div><div class="small">'+frame(m.id+'320')+'</div>'+address(m)+'</div>';
  const body=restricted?'<div class="block">'+icon('shield-x')+'<h2>Review the security warning</h2><p>The sender’s signature failed. Inspect a copy with links disabled.</p>'+
    button('reveal','mail-open','Read restricted copy')+'</div>':read;
  const one=button('decide:once',warm?'check-check':'shield-check',warm?'Accept request':'Trust once',
    warm?'Accept this request for action':'Accept this one request without saving the address','primary');
  const add=warm?button('edit','user-round-check','Edit contact'):button('add','user-round-plus','Add contact','Save this sender for future mail');
  const actions=restricted?'':one+add;
  $('reader').innerHTML=back+'<div class="letter"><header><div class="when">'+
    '<span>'+esc(days[m.day][1])+', 2026</span> · '+m.time+' AM</div>'+
    '<h2>'+esc(m.subject)+'</h2><div class="sender"><div class="avatar">'+
    (m.topic==='Pine Harbor Bank'?icon('building-2'):esc(m.name.split(' ').map(w=>w[0]).slice(0,2).join('')))+
    '</div><div><b>'+esc(nameFor(m))+'</b><span>'+esc(m.email)+'</span></div></div>'+
    '<div class="badges">'+badge(m)+button('security','info','Details','Security details')+'</div></header>'+
    notice+body+'</div><div class="actions">'+(d?'<div class="reviewed"><b>'+esc(actionLabel(d))+' · '+signed(d.points)+'</b>'+
      button('why','info','Why?')+'</div>'+continueButton():
    actions+button('decide:spam','ban','Report spam','Flag this message as deceptive','danger')+
    button('decide:done','check','Done','Archive without trusting the sender'))+'</div>';
}
function continueButton() {
  return button(finished()?'log':'next','arrow-right',finished()?'Shift report':'Next message',null,'primary');
}
function actionLabel(d) {
  return d.action==='once' && d.origin!=='Cold'?'Accept request':labels[d.action];
}
function draw() {
  $('mail').style.setProperty('--accent',workflows[box][1]);
  hud();bars();rail();mailList();reader();
  if(trail[cursor].home) browser();
}
function openMessage(m) {
  if (!m) return;
  if (box!==Game.folder(state,m)) filter='';
  box=Game.folder(state,m);
  select(m);
  draw();
  setPane('mail');
  $('rows').querySelector('.selected')?.scrollIntoView({block:'nearest'});
}
function next() {
  filter='';
  if (finished()) return report();
  openMessage(pending().find(m=>Game.folder(state,m)===box)||pending()[0]);
}
function decide(action,name,route) {
  const m=current, d=Game.decide(state,m,action,name,route);
  if (!d) return;
  modal.close();
  save();chirp(d.points>0);
  toast(signed(d.points)+' pts  ·  '+actionLabel(d)+'  ·  '+m.name,d.points>0);
  if (finished()) {
    openMessage(m);report();
  } else next();
}

function searchForm(value='') {
  return '<form class="search" id="searchform">'+icon('search')+
    '<input id="query" type="search" maxlength="240" autocomplete="off" aria-label="Search the simulated web" placeholder="Search the web" value="'+esc(value)+'">'+
    '<button title="Search" aria-label="Search">'+icon('arrow-right')+'</button></form>';
}
function home() {
  const hints=current ? [current.topic,host(current),current.topic+(current.topic==='Pine Harbor Bank'?' fraud':' contacts')] :
    ['Beacon Studio','Tide Lines','Fieldbook'];
  return '<div class="home"><canvas id="landscape" aria-label="Lighthouse above a wooded harbor at sunset" role="img"></canvas>'+
    '<div class="portal"><div class="lookout">'+icon('binoculars')+'Lookout</div>'+searchForm()+
    '<h3>Suggested searches</h3>'+hints.map(q=>'<button class="suggest" data-go="find:'+esc(q)+'">'+icon('search')+
      '<span>'+esc(q)+'</span>'+icon('arrow-up-left')+'</button>').join('')+
    '<h3>Bookmarks</h3><div class="bookmarks">'+button('page:roster','book-marked','Studio directory')+
    button(state.day===2?'page:policy':'page:staff',state.day===2?'file-text':'library',state.day===2?'Incident log':'Fieldbook')+'</div></div></div>';
}
function searchView(q) {
  const ids=Game.search(state,q);
  return '<div class="results"><button class="lookout" data-go="home">'+icon('binoculars')+'Lookout</button>'+
    searchForm(q)+'<h3>'+ids.length+' result'+(ids.length===1?'':'s')+'</h3>'+
    ids.map(id=>{
      const p=sites[id];
      return '<button class="result" data-go="page:'+id+'"><span class="domain"><i style="background:'+p.color+'">'+p.logo+'</i>'+
        (p.kind==='ad'?'<b>Sponsored</b>':'')+p.url+'</span><strong>'+esc(p.title)+'</strong>'+esc(p.desc)+'</button>';
    }).join('')+
    (ids.length?'':'<p>Lookout only knows the fictional sites in this story. Try a company name or check the studio directory.</p>')+
    button('home','house','Search home')+'</div>';
}
function browser() {
  const page=trail[cursor], dest=sites[page.id];
  const url=dest?'https://'+dest.url:page.unknown||page.query||'lookout.test';
  $('destination').hidden=true;
  $('location').innerHTML=button('back','arrow-left','','Back','',cursor?'':'disabled')+
    button('forward','arrow-right','','Forward','',cursor<trail.length-1?'':'disabled')+
    button('home','house','','Search home')+'<form id="navigate">'+icon('globe')+
    '<input id="url" maxlength="240" value="'+esc(url)+'" autocomplete="off" spellcheck="false" aria-label="Search or enter a fictional address">'+
    (copied?button('paste','clipboard-list','','Paste copied address'):'')+
    '<button aria-label="Go" title="Go">'+icon('arrow-right')+'</button></form>';
  let content;
  if (page.home) content=home();
  else if (page.query) content=searchView(page.query);
  else if (dest) {
    content=(dest.kind==='trap'?'<div class="hazard">'+icon('triangle-alert')+'Simulation only · Unsafe action</div>':'')+
      frame(page.id);
  } else {
    content='<div class="unavailable">'+icon('globe')+'<h2>Page unavailable</h2><p>This address is outside the current story. No connection was made.</p>'+
      button('home','house','Back to Lookout')+'</div>';
  }
  $('page').innerHTML=content;
  $('page').scrollTop=0;
  if (page.home) landscape($('landscape'));
}
function navigate(page) {
  modal.close();
  if (page.id && !Game.available(state,page.id)) {
    if(page.id==='policy') return popup('Payment policy','<p>Call an established number to confirm all payment changes. Inez never asks for vouchers. The incident log opens on Wednesday.</p>');
    return;
  }
  if (page.id && Game.visit(state,page.id)) {
    save();hud();chirp(false);
    toast('−30 pts  ·  Unsafe action simulated. No real data was sent.',false);
  }
  trail=trail.slice(0,cursor+1);
  trail.push(page);
  if(trail.length>60) trail.shift();
  cursor=trail.length-1;
  if (maximized==='mail') {maximized='';bars();}
  setPane('browser');
  browser();
}
function previewLink(node) {
  const id=node?.closest('[data-go^="page:"]')?.dataset.go.slice(5);
  $('destination').hidden=!id;
  if(id) $('destination').textContent='https://'+sites[id].url;
}
function popup(title,content,iconName='info') {
  $('toast').hidden=true;
  modal.innerHTML='<header>'+icon(iconName)+'<h2>'+esc(title)+'</h2>'+
    button('dismiss','x','','Close')+'</header><div class="dialog-body">'+content+'</div>';
  if(!modal.open) modal.showModal();
  modal.scrollTop=0;
}
function notes() {
  const [title,date,summary]=days[state.day];
  popup('Studio notes','<h3>'+date+' · '+title+'</h3><p>'+summary+'</p>'+
    '<p>Use Contacts for ongoing partners. Trust a one-off request once, mark routine notices Done and report deceptive mail as spam.</p>'+
    '<p>— Inez Park, director of Beacon Studio</p><div class="buttons">'+button('page:roster','book-marked','Directory')+
    (state.day===2?button('page:policy','file-text','Incident log'):'')+
    button('dismiss','check','Got it',null,'primary')+'</div>','notebook-text');
}
function how() {
  popup('How to play','<p>You’re covering Beacon Studio’s inbox for three days. Review five emails each day. Keep legitimate work moving and stop scams.</p>'+
    '<h3>Investigate</h3><p>Read Studio notes, inspect the signature badge and compare addresses with independent sources in Lookout. Search results may include misleading ads. All pages are simulated.</p>'+
    '<h3>Make a decision</h3><dl><dt>Trust once</dt><dd>Handle one real request. For a saved sender, choose Accept request.</dd>'+
    '<dt>Add contact</dt><dd>Save a recurring partner. Future mail from that address skips Cold and enters Action or FYI.</dd>'+
    '<dt>Report spam</dt><dd>Flag scams, even from known senders.</dd><dt>Done</dt><dd>Archive a routine notice that needs no action.</dd></dl>'+
    '<h3>Scoring</h3><p>Earn 100 points for the best call. Cautious alternatives may earn partial credit. Trusting a scam costs 50 points, saving it costs 100. Flagging genuine mail costs 50. Triggering an unsafe web action costs 30 the first time.</p>'+
    '<p>'+(saved?'Your progress is saved in this browser.':'Browser storage is unavailable. Keep this tab open to continue.')+
    ' No real email, external browsing or downloads are involved.</p>'+
    '<p>Built with Lizard Mail. Its renderer drew every email body and website in this game. The security findings are scripted for this exercise.</p><div class="buttons">'+
    button('notes','notebook-text','Studio notes')+button('dismiss','check','Play',null,'primary')+'</div>','gamepad-2');
}
function security() {
  const m=current;
  const explain={
    pass:'This domain signed the message. A signature cannot establish who runs the domain or who used the mailbox.',
    failed:'A signature did not verify. The message may have changed or the sender may be impersonating someone.',
    provider:'Your provider saw a signature at delivery. Lizard could not independently verify it.',
    unsigned:'There is no verified domain signature. Check the address with a source you already trust.'
  };
  popup('Security details','<h3>Message headers</h3><dl><dt>From</dt><dd>'+esc(m.name)+' &lt;'+esc(m.email)+
    '&gt;</dd><dt>Reply-To</dt><dd>'+esc(m.reply||m.email)+'</dd><dt>Received</dt><dd>'+days[m.day][1]+', 2026 · '+m.time+' AM</dd></dl>'+
    '<h3>Domain signature · '+esc(host(m))+'</h3><p>'+explain[m.signature]+'</p>'+
    (m.finding?'<p class="caution">'+esc(m.finding)+'</p>':'')+
    (m.link?'<h3>Link destination</h3><p>https://'+esc(sites[m.link].url)+'</p>':'')+
    '<div class="buttons">'+button('dismiss','check','Return to mail',null,'primary')+'</div>','shield');
}
function contacts() {
  const people=Object.entries(state.contacts);
  popup('Contacts',people.map(([email,c])=>'<button class="person" data-go="person:'+email+'">'+icon('user-round')+
      '<span><b>'+esc(c.name)+'</b><small>'+esc(email)+'</small></span>'+c.box+icon('chevron-right')+'</button>').join('')+
    (!people.length?'<p>Your address book is empty. Use Add contact on a message to save a regular partner.</p>':'')+
    '<p>Future messages from saved addresses arrive in the inbox you choose. Always check unusual requests.</p>','contact-round');
}
let editing;
function contactForm(email) {
  editing=email;
  const c=state.contacts[email];
  popup(c?'Edit contact':'Add contact','<form id="saveperson"><strong class="identity">'+esc(email)+'</strong>'+
    '<p>Make sure you trust this address. Check the claimed name before saving.</p>'+
    '<label class="name">Display name<input id="fullname" maxlength="64" required pattern=".*\\S.*" value="'+esc(c?.name||current.name)+'"></label>'+
    '<fieldset><legend>Route future messages to</legend>'+
    ['Action','FYI'].map(id=>'<label><input type="radio" name="route" value="'+id+'" '+((c?.box||'Action')===id?'checked':'')+'>'+id+'</label>').join('')+
    '</fieldset><div class="buttons">'+(c?button('remove','trash-2','Remove',null,'danger'):'')+
    button('dismiss',null,'Cancel')+'<button class="primary">'+icon('user-round-plus')+(c?'Save':'Add contact')+'</button></div></form>','contact-round');
}
function review(m) {
  const d=state.decisions[m.id], best=m.answer==='once'&&d.origin!=='Cold'?'Accept request':labels[m.answer];
  return '<div class="entry"><h4>'+esc(m.subject)+'<span class="'+(d.points===100?'right':'miss')+'">'+signed(d.points)+'</span></h4>'+
    '<small>'+actionLabel(d)+(d.action===m.answer?'':' · Best choice — '+best)+'</small><p>'+esc(m.why)+'</p>'+
    button('read:'+m.id,'mail','Read message')+'</div>';
}
function report() {
  const complete=finished(), last=complete&&finalDay();
  let text='<div class="summary">'+sprite('star')+'<b>'+Game.points(state)+' / '+days.length*500+' pts</b></div>';
  if(complete) text+='<p>'+(last?(Game.points(state)===1500?'Perfect run! You protected Beacon Studio and kept every job on track.':'Your three days at Beacon Studio are complete. Review your calls below or try another run.'):'You’ve reviewed today’s five messages. Your address book carries over to the next shift.')+'</p>';
  else if (!Object.keys(state.decisions).length && !state.hazards.length) text+='<p>Your decisions and their explanations will appear here.</p>';
  for(let i=state.day;i>=0;i--) {
    const done=messages.filter(m=>m.day===i && state.decisions[m.id]);
    if (!done.length && !state.hazards.some(h=>h.day===i)) continue;
    text+='<h3>'+days[i][1]+' · '+Game.points(state,i)+' pts</h3>'+
      state.hazards.filter(h=>h.day===i).map(h=>'<p class="caution">Unsafe web action · '+esc(sites[h.id].title)+' · −30</p>').join('')+
      done.map(review).join('');
  }
  popup(last?'Final report':complete?'Shift report':'Decision log',text+'<div class="buttons sticky">'+
    button('dismiss','arrow-left','Back to desk')+(complete?button(last?'reset':'advance',last?'rotate-ccw':'arrow-right',last?'Play again':'Next day',null,'primary'):'')+'</div>',last?'trophy':'history');
}

function handle(action, value) {
  switch (action) {
    case 'menu': $('rail').classList.toggle('drawer'); break;
    case 'show': setPane(value);break;
    case 'list': setPane('mail',true);break;
    case 'size':
      maximized=maximized===value?'':value;
      setPane(value);bars();break;
    case 'box':
      box=value;filter='';
      select(rows()[0]);setPane('mail',true);draw();break;
    case 'read':
      if(modal.open) filter='';
      modal.close();
      if (maximized==='browser') maximized='';
      openMessage(messages.find(m=>m.id===value));break;
    case 'security': security();break;
    case 'reveal': revealed.add(current.id);reader();break;
    case 'decide': decide(value);break;
    case 'next': next();break;
    case 'add': case 'edit': contactForm(current.email);break;
    case 'person': contactForm(value);break;
    case 'contacts': contacts();break;
    case 'remove':
      delete state.contacts[editing];
      if(current) box=Game.folder(state,current);
      save();draw();contacts();break;
    case 'why': popup('Decision review',review(current));break;
    case 'notes': notes();break;
    case 'how': how();break;
    case 'log': report();break;
    case 'sound': sound=!sound;chirp();save();hud();break;
    case 'advance':
      if (!finished() || finalDay()) break;
      modal.close();state.day++;
      trail=[{home:true}];cursor=0;
      maximized='';copied='';
      startDay();notes();break;
    case 'reset': popup('Restart game?','<p>Clear your score, contacts and decisions and return to Monday?</p><div class="buttons">'+
      button('dismiss',null,'Cancel')+button('restart','rotate-ccw','Restart',null,'primary')+'</div>','rotate-ccw');break;
    case 'restart':
      modal.close();state=Game.fresh();copied='';revealed.clear();
      trail=[{home:true}];cursor=0;maximized='';
      startDay();break;
    case 'dismiss': modal.close();break;
    case 'page': navigate({id:value});break;
    case 'find': navigate({query:value});break;
    case 'home': navigate({home:true});break;
    case 'back': case 'forward':
      cursor=Math.max(0,Math.min(trail.length-1,cursor+(action==='back'?-1:1)));
      browser();break;
    case 'open-link':
      popup('Review link','<p>https://'+esc(sites[current.link].url)+'</p><p>'+esc(current.finding||'Check the destination before continuing.')+'</p><div class="buttons">'+
        button('dismiss',null,'Cancel')+button('page:'+current.link,'globe','Open in browser',null,'primary')+'</div>','link');break;
    case 'copy':
      copied='https://'+sites[current.link].url;
      navigator.clipboard?.writeText(copied).catch(()=>{});
      if (!$('location').querySelector('[data-go="paste"]')) {
        $('url').insertAdjacentHTML('afterend',button('paste','clipboard-list','','Paste copied address'));
      }
      toast('Copied · Use the browser’s clipboard button to paste.');
      break;
    case 'paste':
      $('url').value=copied;$('url').focus();$('url').select();break;
  }
}
document.addEventListener('click',event=>{
  const node=event.target.closest('[data-go]');
  if(!event.target.closest('#rail,[data-go="menu"]')) $('rail').classList.remove('drawer');
  if(node) {
    const [action,...rest]=node.dataset.go.split(':');
    handle(action,rest.join(':'));
  }
});
document.addEventListener('submit',event=>{
  event.preventDefault();
  if(event.target.id==='searchform') {
    const q=$('query').value.trim();
    if(q)navigate({query:q});
  } else if(event.target.id==='navigate') navigate(Game.locate(state,$('url').value));
  else if(event.target.id==='saveperson') {
    const name=$('fullname').value.trim(), route=new FormData(event.target).get('route');
    if (!name) return;
    if(state.contacts[editing]) {
      state.contacts[editing]={name,box:route};
      modal.close();
      if(current)box=Game.folder(state,current);
      save();draw();toast('Contact updated');
    } else if(current.email===editing) decide('add',name,route);
  }
});
document.addEventListener('input',e=>{
  if (e.target.id==='filter') {filter=e.target.value;listRows();}
});
$('location').addEventListener('focusin',e=>{if(e.target.id==='url')e.target.select();});
for(const event of ['mouseover','focusin']) $('page').addEventListener(event,e=>previewLink(e.target));
for(const event of ['mouseleave','focusout']) $('page').addEventListener(event,()=>previewLink());
document.addEventListener('keydown',e=>{
  if (modal.open || e.metaKey || e.ctrlKey || e.altKey || e.target.closest('input,textarea')) return;
  if(e.key==='Escape') {
    $('rail').classList.remove('drawer');
    if(maximized) handle('size',maximized);
    return;
  }
  if (e.key==='?') return how();
  if(e.target.closest('#browser') || (narrow.matches&&mobilePane==='browser') || maximized==='browser')return;
  if(['j','k','ArrowUp','ArrowDown'].includes(e.key)) {
    const items=rows(), i=items.indexOf(current);
    e.preventDefault();
    openMessage(items[i+(['j','ArrowDown'].includes(e.key)?1:-1)]);
  }
});
narrow.addEventListener('change',()=>{maximized='';setPane(mobilePane);bars();});
startDay();
