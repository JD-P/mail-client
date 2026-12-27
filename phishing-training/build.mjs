// Build with Node 22+ and a current native Parr Mail renderer. No web server or JS packages required.
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync, cpSync, mkdirSync } from 'node:fs';
import { deflateSync, crc32 } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { join, resolve } from 'node:path';
import assert from 'node:assert/strict';
import { days, messages, sites } from './cases.mjs';
const root = fileURLToPath(new URL('.',import.meta.url));
const repo = resolve(root,'..');
const bin = resolve(process.argv[2] || join(repo,'target/debug/lizard'));
const dist = join(root,'dist');
mkdirSync(join(dist,'frames'), {recursive:true});
cpSync(join(root,'web'),dist,{recursive:true});
for(const asset of ['NotoSans-Regular.ttf','NotoSans-SemiBold.ttf','NotoSans-OFL.txt','parr-mail.png'])
  cpSync(join(repo,'crates/mail-gui/assets',asset),join(dist,'assets',asset));
cpSync(join(repo,'LICENSE'),join(dist,'assets/license.txt'));
const icons=readFileSync(join(dist,'assets/icons.svg'),'utf8').replaceAll('<symbol id="','<symbol id="i-');
const html=readFileSync(join(dist,'index.html'),'utf8');
writeFileSync(join(dist,'index.html'),html.replace('<!-- icons -->',icons.replace('<svg ','<svg style="display:none" aria-hidden="true" ')));

// Encode the worker's bounded 2x RGBA surface without any native codec dependency.
function u32(n){const buf=Buffer.alloc(4);buf.writeUInt32BE(n);return buf;}
function chunk(name,...parts) {
  const bytes=Buffer.concat([Buffer.from(name),...parts]);
  return Buffer.concat([u32(bytes.length-4),bytes,u32(crc32(bytes))]);
}
function png(data,width,height) {
  const stride=width*4, rows=Buffer.alloc((stride+1)*height);
  for(let y=0;y<height;y++) data.copy(rows,y*(stride+1)+1,y*stride,(y+1)*stride);
  return Buffer.concat([Buffer.from('89504e470d0a1a0a','hex'),
    chunk('IHDR',u32(width),u32(height),Buffer.from([8,6,0,0,0])),
    chunk('IDAT',deflateSync(rows,{level:9})),chunk('IEND')]);
}
const frames={};
const lookup=new Map(Object.entries(sites).map(([k,[url]])=>['https://'+url,k]));
function render(id,source,width) {
  const height=1800, scale=2;
  const job=Buffer.from(JSON.stringify({html:source,width,height,selection_geometry:true,
    compact_surface:true,raster_scale:scale}));
  const header=Buffer.alloc(8);header.writeBigUInt64LE(BigInt(job.length));
  const {status,error,stderr,stdout}=spawnSync(bin,['worker-stdio'],{
    input:Buffer.concat([header,job]),maxBuffer:32*1024*1024,timeout:30000});
  if(error) throw error;
  assert.equal(status,0,id+' '+stderr);
  const size=Number(stdout.readBigUInt64LE()), h=size/(4*width*scale*scale);
  assert(Number.isInteger(h)&&h>0&&h<=height);
  const bytes=Number(stdout.readBigUInt64LE(size+8));
  assert(bytes<=16777216 && size+bytes+16===stdout.length);
  const meta=JSON.parse(stdout.subarray(size+16));
  assert(meta.selection_complete && meta.reader_content_height<h+1 && meta.reader_content_height<height,
    id+' needs a current Parr Mail build and unclipped selection metadata');
  assert.equal(meta.remote_image_sources.length,0);
  function box(x,y,w,t) {
    assert([x,y,w,t].every(Number.isSafeInteger) && x>=0 && y>=0 && w>=0 && t>=0 &&
      x+w<=width*60 && y+t<=h*60,id+' invalid bounds');
    return [x,y,w,t].map(n=>Math.round(n/6)/10);
  }
  const links=meta.reader_links.map(({destination,rectangles})=>{
    const target=lookup.get(destination);
    assert(target&&rectangles.length>0,'unknown page '+destination);
    return [target,rectangles.map(({x,y,w,h})=>box(x,y,w,h))];
  });
  const text=Buffer.from(meta.selection_text);
  const lines=[];
  let prev;
  for(const f of meta.selection_fragments) {
    const {logical_start:a,logical_end:b,x,y,width:w,height:t}=f;
    assert(Number.isInteger(a)&&Number.isInteger(b)&&a>=0&&a<b&&b<=text.length&&!f.rtl);
    box(x,y,w,t);
    if(prev&&prev.y===y&&prev.t===t&&a>=prev.end&&x>=prev.x&&x-prev.right<500) {
      prev.end=b;prev.right=x+w;
    } else {
      prev={x,y,t,start:a,end:b,right:x+w};lines.push(prev);
    }
  }
  const rows=lines.map(p=>[...box(p.x,p.y,p.right-p.x,p.t),text.toString('utf8',p.start,p.end)]);
  assert(rows.length&&rows.every(row=>!row[4].includes('�')));
  const bottom=Math.ceil(Math.max(meta.reader_content_height,...rows.map(r=>r[1]+r[3])));
  assert(bottom<=h);
  frames[id]={width,height:bottom,rows,links};
  writeFileSync(join(dist,'frames',id+'.png'),png(stdout.subarray(8,8+size),width*scale,bottom*scale));
}
const esc=t=>t.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
const head='<!doctype html><meta charset="utf-8"><style>html,body,p,h1,h2{margin:0;padding:0}body{font:17px/26px Arial;color:#1b2535}';
for(const m of messages) {
  const body=m.body.map((p,i)=>'<p'+(i===m.body.length-1?' style="margin:0"':'')+'>'+esc(p)+'</p>').join('');
  const source=head+'html,body{background:#f7f4ec} p{margin-bottom:17px}</style>'+body;
  for(const width of [320,410])render(m.id+width,source,width);
}
for(const [id,[url,brand,title,logo,color,desc,headline,copy,subtitle,detail,more]] of Object.entries(sites)) {
  const news=brand==='The Port Ledger'||brand==='Fieldbook';
  const css='html,body{background:white} .hero{background:'+color+';padding:24px;color:white;font:bold 23px/28px '+(news?'Georgia':'Arial')+'} .article{padding:24px} h1{font:bold 29px/33px Georgia;margin:0 0 16px} h2{font:bold 19px/24px Arial;margin:20px 0 8px} .line{border-top:1px solid #ddd;margin-top:22px;padding-top:14px} a{color:#215ab0;display:block;margin-bottom:12px}';
  const dest=more.map(k=>'<a href="https://'+sites[k][0]+'">'+esc(sites[k][2])+'</a>').join('');
  const source=head+css+'</style><div class="hero">'+esc(brand)+'</div><div class="article"><h1>'+esc(headline)+'</h1><p>'+esc(copy)+'</p><h2>'+esc(subtitle)+'</h2><p>'+esc(detail)+'</p><div class="line">'+dest+'</div></div>';
  render(id,source,400);
  assert.deepEqual(frames[id].links.map(x=>x[0]),more);
}
writeFileSync(join(dist,'campaign.js'),'window.campaign='+JSON.stringify({days,messages,frames,
  sites:Object.fromEntries(Object.entries(sites).map(([id,[url,name,title,logo,color,desc,,,,,,kind]])=>
    [id,{url,name,title,logo,color,desc,kind}]))})+';\n');
console.log('Rendered',Object.keys(frames).length,'Parr Mail frames to',dist);
