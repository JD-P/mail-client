// Run with node --test test.mjs after build.mjs.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { messages, days, sites } from './cases.mjs';

const file = name => readFileSync(new URL('./dist/'+name,import.meta.url));
globalThis.window = globalThis;
await import('./dist/campaign.js');
await import('./dist/game.js');
const game = globalThis.Game;
const item = id => campaign.messages.find(m=>m.id===id);

test('every case and destination has current, selectable Lizard output',()=>{
  assert.deepEqual(campaign.messages,JSON.parse(JSON.stringify(messages)));
  assert.deepEqual(campaign.days,days);
  assert.equal(new Set(messages.map(m=>m.id)).size,messages.length);
  const all = messages.flatMap(m=>[m.id+'320',m.id+'410']).concat(Object.keys(sites));
  assert.equal(Object.keys(campaign.frames).length,all.length);
  for(const id of all){
    const f=campaign.frames[id], png=file('frames/'+id+'.png');
    assert.equal(png.readUInt32BE(16),f.width*2);
    assert.equal(png.readUInt32BE(20),f.height*2);
    assert(f.rows.length>0);
    for(const [target,boxes] of f.links) {
      assert(Object.hasOwn(sites,target));
      assert(boxes.length>0);
    }
  }
  for (const [id,[url]] of Object.entries(sites)){
    assert.match(url,/^[a-z0-9-]+\.test(\/[a-z0-9-]+)?$/);
    assert.equal(game.locate({day:2},'https://'+url).id,id);
  }
  for (const m of messages) {
    assert(!m.link || game.available({day:m.day},m.link));
    assert(game.search({day:m.day},m.topic).length);
  }
});

test('a complete campaign can earn full marks and cannot score twice',()=>{
  let s=game.fresh();
  for (let i=0;i<days.length;i++){
    s.day=i;
    assert.equal(game.pending(s).length,5);
    for(const m of game.pending(s)){
      if(m.id==='change') assert.equal(game.inbox(s,m),'Action');
      assert.equal(game.decide(s,m,m.answer,m.name,'Action').points,100);
      assert.equal(game.decide(s,m,m.answer,m.name,'Action'),undefined);
    }
    assert.equal(game.points(s,i),500);
    assert.deepEqual(game.pending(s),[]);
    s=game.restore(JSON.stringify(s));
  }
  assert.equal(game.points(s),1500);
  assert.equal(game.folder(s,item('change')),'Spam');
  assert.equal(game.folder(s,item('poster')),'Action');
  assert.equal(game.folder(s,item('receipt')),'Done');
});

test('saved senders including impostors bypass Cold, one-off trust does not',()=>{
  const s=game.fresh();
  assert.equal(game.decide(s,item('alert'),'add','Bank','FYI').points,-100);
  game.decide(s,item('poster'),'once');
  s.day=2;
  assert.equal(game.inbox(s,item('support')),'FYI');
  assert.equal(game.inbox(s,item('change')),'Cold');
  assert.equal(game.inbox(s,item('voucher')),'Cold');
  assert.equal(game.decide(s,item('change'),'spam').points,100);
  assert.equal(game.decide(s,item('voucher'),'once'),undefined);
});

test('search, direct navigation, time gates and unsafe actions stay inside the story',()=>{
  const s=game.fresh();
  const hits=game.search(s,'Pine Harbor Bank');
  assert.equal(hits[0],'imitation');
  assert(hits.includes('bank') && hits.includes('banknews') && hits.includes('guide'));
  assert(!game.search(s,'Fern Press').includes('incident'));
  for (const address of ['https://outside.example','file:///tmp/document','https://ledger.test/fern','https://pineharbor.test.example']){
    assert.deepEqual(game.locate(s,address),{unknown:address});
  }
  assert(game.visit(s,'banktrap'));
  assert(!game.visit(s,'banktrap'));
  assert(!game.visit(s,'bank'));
  s.day=2;
  assert.equal(game.points(s),-30);
  assert(game.search(s,'Fern Press').includes('incident'));
  assert.equal(game.locate(s,'https://ledger.test/fern').id,'incident');
  assert.equal(game.points(s,2),0);
  assert.deepEqual(game.restore('bad json'),game.fresh());
});
