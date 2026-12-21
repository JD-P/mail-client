// Tiny original sprites and a palette-limited, deterministic scene for Lookout.
function sprite(kind) {
  const shapes = {
    mail: [
      '                 rr   ',
      '                rrrr  ',
      '  bbbbbbbbbbb  rrwwrr ',
      ' bwwwwwwwwwwwrrrwwrrrr',
      ' bbaaaaaaaaaarrrwwrrrr',
      ' babbaaaaaaaaarrrrrrr ',
      ' baabbaaaaaaaa rrrrr  ',
      ' baaaabbaaaaabb  rr   ',
      ' baaaaaabbabbaaaaab   ',
      ' baaaccaaabaaaaaaab   ',
      ' baaccaaccaaaaccaab   ',
      ' bacaacaaaaaaaaccab   ',
      ' bccccccccccccccccb   ',
      '  bbbbbbbbbbbbbbbb    '],
    star: [
      '       oo       ',
      '      oyyo      ',
      '      oyyo      ',
      '     oywwyo     ',
      ' oooooywyyooooo ',
      'oyyyyyyyyyyyyyyo',
      ' oyywyyyyyyyygo ',
      '  oywyyyyyyygo  ',
      '   oyyyyyyygo   ',
      '   oyyyyyyggo   ',
      '  oyyyyyyyyggo  ',
      '  oyyygogyyggo  ',
      '  oyggo oggggo  ',
      '  oggo   ogggo  ',
      '  oo       oo   '],
  };
  const colors = {a:'#e4f5ff',b:'#5aa2ff',c:'#a8cfff',r:'#ff594e',w:'#fff',o:'#e68123',y:'#ffdf52',g:'#ffac27'};
  const rows=shapes[kind];
  const paths=Object.entries(colors).map(([key,color])=>{
    let d='';
    rows.forEach((row,y)=>[...row].forEach((c,x)=>{if(c===key)d+='M'+x+' '+y+'h1v1h-1z';}));
    return d ? '<path fill="'+color+'" d="'+d+'"/>' : '';
  });
  return '<svg class="pixel '+kind+'" aria-hidden="true" viewBox="0 0 '+rows[0].length+' '+rows.length+'" shape-rendering="crispEdges">'+paths.join('')+'</svg>';
}

function landscape(canvas) {
  const ctx=canvas.getContext('2d'), W=240, H=96;
  canvas.width=W;
  canvas.height=H;
  let seed=87;
  function random(n) { seed=(seed*16807)%2147483647;return Math.floor(n*seed/2147483647); }
  function rect(c,x,y,w=1,h=1) {ctx.fillStyle=c;ctx.fillRect(Math.floor(x),Math.floor(y),Math.ceil(w),Math.ceil(h));}
  function line(c,x,y,u,v) {
    const n=Math.max(Math.abs(u-x),Math.abs(v-y));
    for(let i=0;i<=n;i++) rect(c,x+(u-x)*i/n,y+(v-y)*i/n);
  }
  function disk(c,x,y,r) {
    for(let k=-r;k<=r;k++){
      const d=Math.round(Math.sqrt(r*r-k*k));
      rect(c,x-d,y+k,d*2+1);
    }
  }
  ['#78b7f3','#8fc5f6','#a8d5fb','#c2e1ff','#ffe9cc','#ffcc98'].forEach((c,i)=>rect(c,0,i*10,W,11));
  disk('#ffedb9',102,34,18);
  disk('#fff9cf',102,34,16);
  for(const [x,y,size] of [[18,19,10],[62,24,5],[155,17,7],[216,26,13],[39,34,6],[132,31,3],[-2,31,6]]) {
    for(let k=0;k<10;k++) {
      const d=random(size*4)-size*2, h=Math.ceil((1-Math.abs(d)/(size*2))*size)+random(3);
      rect('#fffaf0',x+d,y-h,random(size)+4,h);
    }
    rect('#ffe7cd',x-size*2-2,y-2,size*4+8,2);
    rect('#fffaf0',x-size*2-9,y-2,10);
    rect('#fffaf0',x+size*2+7,y-4,7);
  }
  for (const [x,y] of [[78,14],[86,11],[87,18],[147,28]]) {
    rect('#2b4773',x,y,2);rect('#2b4773',x+2,y+1,1);rect('#2b4773',x+3,y,2);
  }
  const tree=(x,base,h,c)=>{
    rect(c,x,base-h,1,h);
    for(let i=2;i<h-2;i++){
      const r=Math.floor(i*0.22-(i%4)*0.35);
      rect(c,x-r,base-h+i,r*2+1);
    }
  };
  function ridge(knots,color,light,trees) {
    let k=1;
    for(let x=0;x<W;x++){
      if(x>knots[k][0]) k++;
      const [u,v]=knots[k-1],[a,b]=knots[k];
      const y=Math.round(v+(b-v)*(x-u)/(a-u))+random(2);
      rect(color,x,y,1,H-y);
      if(light && ((b<v && x>100)||(b>v && x<=100))) rect(light,x,y,1,random(4)+1+Math.round(0.25*(a-x)));
      if(trees&&random(3)===0)tree(x,y+1,3+random(trees),color);
    }
  }
  ridge([[0,24],[35,43],[57,28],[64,35],[73,32],[99,52],[116,45],[125,48],[153,25],[170,42],[179,36],[198,45],[225,18],[240,25]],'#7493c7','#ffdab9');
  ridge([[0,32],[22,27],[67,51],[83,46],[103,55],[138,48],[152,50],[195,32],[220,46],[240,38]],'#497db1','#87acda');
  ridge([[0,34],[50,49],[85,59],[120,61],[157,50],[183,52],[240,30]],'#366894',null,4);
  rect('#8ad1e9',0,60,W,36);
  for(let i=0;i<160;i++) {
    const y=random(36), x=random(240);
    rect(y>15?'#55add2':'#bce8f1',x,60+y,random(15)+1);
    if(i%3===0) rect(i%2?'#fff3c4':'#ffcf92',102-random(11+y/2),60+y,random(24)+1);
  }
  ridge([[0,40],[27,49],[48,62],[78,69],[82,70],[83,110],[126,110],[127,75],[157,62],[190,57],[240,35]],'#225373',null,7);
  // Beacon Point lighthouse
  const dark='#152f50',sun='#fff7db',shade='#c1d0dc',red='#d45444';
  rect(dark,179,35,10,27);
  for(let i=0;i<25;i++){
    const w=3+Math.floor(i/11);
    rect((i>6&&i<12)?red:sun,184-w,36+i,w+1);
    rect((i>6&&i<12)?'#9b3d43':shade,185,36+i,w-1);
  }
  rect(dark,177,34,14,2);rect(dark,179,28,10,6);rect('#ffbc64',180,29,8,5);
  rect('#fff7b9',181,29,4,4);rect(dark,183,29,1,5);
  for(let i=0;i<5;i++)rect(i<4?red:dark,183-i,23+i,2*i+2);
  rect(dark,183,20,1,4);rect(dark,182,39,2,3);rect(dark,182,51,2,3);
  rect(red,191,54,12,2);rect(sun,192,56,10,5);rect(dark,197,57,2,4);
  ridge([[0,50],[42,70],[77,82],[78,113],[105,118],[106,85],[145,78],[174,61],[195,60],[215,56],[240,42]],'#143d59',null,0);
  for(let i=0;i<43;i++) {
    const x=random(57), h=random(25)+5;
    tree(x,65+Math.floor(x*0.4),h,'#143d59');tree(239-random(32),65,h,'#143d59');
  }
  for(let i=0;i<63;i++) {
    const x=random(78), h=random(23)+5;
    tree(x,92+Math.floor(x*0.25),h+Math.floor((70-x)*0.36),'#0b273e');
    tree(239-x,86+Math.floor(x*0.29),h+Math.floor((68-x)*0.36),'#0b273e');
  }
  for(let x=0;x<240;x++){
    const h=Math.round(13*Math.cos(x/37))+random(3);
    rect('#0b273e',x,92-h,1,20);
  }
}
