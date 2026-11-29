#!/usr/bin/env python3
"""Small independently specified cases, including unsanitized parser fixtures."""
import json,pathlib
ROOT=pathlib.Path(__file__).resolve().parents[1];OUT=ROOT/'tests/fixtures';OUT.mkdir(exist_ok=True)
BASE='<!doctype html><meta charset="utf-8"><style>html,body{margin:0;padding:0;background:white}body{font:16px/24px "DejaVu Sans"}p{margin:0}</style>'
cases=[]
def add(name,html,features,**extra):
    (OUT/(name+'.html')).write_text(BASE+html,encoding='utf-8')
    case=dict(name=name,file='tests/fixtures/'+name+'.html',features=features,width=800,height=600)
    case.update(extra)
    cases.append(case)
def retain(name,features,width=360,height=260):
    """Keep a minimized differential fixture whose source is already reviewed."""
    path=OUT/(name+'.html')
    if not path.is_file():
        raise FileNotFoundError(path)
    cases.append(dict(name=name,file='tests/fixtures/'+name+'.html',features=features,width=width,height=height))
add('block-box','<div style="width:120px;height:60px;padding:10px;border:4px solid #204080;background:#83a6df"></div>',['css-width','css-height','css-padding','css-border','css-background-color'])
add('center-auto','<div style="width:200px;height:80px;margin:20px auto;background:#4169e1"></div>',['css-margin','css-width'])
add('margin-collapse','<div style="height:30px;margin-bottom:25px;background:red"></div><div style="height:40px;margin-top:40px;background:blue"></div>',['css-margin'])
add('negative-margins','<div style="width:200px;height:40px;margin-left:-20px;background:green"></div>',['css-margin'])
add('padding-four','<div style="width:100px;height:40px;padding:5px 10px 15px 20px;background:#6699cc;border:3px solid black"></div>',['css-padding','css-border'])
add('border-sides','<div style="width:150px;height:80px;border-top:4px solid red;border-right:8px dashed green;border-bottom:6px dotted blue;border-left:3px double black"></div>',['css-border'])
add('rounded','<div style="width:200px;height:100px;border:4px solid #204080;border-radius:20px;background:#add8e6"></div>',['css-border-radius','css-border'])
add('rounded-dotted-pill','<div style="border-style:dotted;border-radius:3px"></div>',['css-border-radius','css-border'])
add('rounded-dotted-underlay','<div style="padding:8px;border:1px dotted;border-radius:3px;outline:2px solid #111;outline-offset:-2px"></div>',['css-border-radius','css-border','css-outline'])
add('rounded-outset-uneven','<div style="width:127px;padding:3px;border-width:2px 4px;border-style:outset;border-radius:17px 4px"></div>',['css-border-radius','css-border'],width=360,height=260)
add('rounded-outset-background','<div style="padding:8px;border-style:outset;border-radius:17px 4px;background:#79b"></div>',['css-border-radius','css-border','css-background-color'],width=320,height=240)
add('rounded-outset-gradient','<div style="width:41px;padding:8px;border-style:outset;border-radius:17px 4px;background:linear-gradient(135deg,#fff 20%,#3a7 70%)"></div>',['css-border-radius','css-border','css-linear-gradient','css-background-repeat'])
add('display-none','<div style="display:none;height:100px;background:red">hidden</div><div style="width:100px;height:50px;background:green"></div>',['css-display-none','css-display'])
add('cascade','<style>div{background:red;width:100px;height:50px}.x{background:green}#winner{background:blue}</style><div class="x" id="winner"></div>',['css-selector-type','css-selector-class','css-selector-id','html-style'])
add('important','<style>.x{background:green!important;width:100px;height:50px}</style><div class="x" style="background:red"></div>',['css-important','html-style'])
add('shorthand-important','<style>div{padding-left:30px!important;padding:10px;width:100px;height:50px;background:blue}</style><div></div>',['css-important','css-padding'])
add('invalid-declaration','<style>div{width:100px;width:potato;height:50px;background:green}</style><div></div>',['html-style'])
add('selectors','<style>.outer > div.x + div[data-x="yes"]{width:100px;height:50px;background:blue}</style><section class="outer"><div class="x"></div><div data-x="yes"></div></section>',['css-selector-child','css-selector-adjacent-sibling','css-selector-attribute','css-selector-chaining'])
add('general-sibling','<style>h2 ~ div{width:100px;height:30px;background:green}h2{display:none}</style><h2>x</h2><span></span><div></div><div></div>',['css-selector-general-sibling'])
add('descendant-universal','<style>.outer * div{width:100px;height:40px;background:green}</style><section class="outer"><article><div></div></article></section>',['css-selector-descendant','css-selector-universal'])
add('media','<style>.x{width:100px;height:50px;background:red}@media screen and (min-width:600px){.x{background:green}}</style><div class="x"></div>',['css-at-media'])
add('media-narrow','<style>.x{width:100px;height:50px;background:red}@media (max-width:400px){.x{background:green}}</style><div class="x"></div>',['css-at-media'])
cases[-1]['width']=320
add('percent-units','<div style="width:50%;height:60px;background:#009988"><div style="width:50%;height:30px;background:blue"></div></div>',['css-unit-percent','css-width'])
add('absolute-units','<div style="width:1in;height:12pt;background:green"></div><div style="width:2.54cm;height:1pc;background:blue"></div>',['css-unit-in','css-unit-pt','css-unit-pc','css-unit-cm'])
add('max-min','<div style="width:600px;max-width:300px;height:50px;min-height:70px;background:blue"></div>',['css-max-width','css-min-height'])
add('box-sizing','<div style="box-sizing:border-box;width:200px;height:100px;padding:20px;border:5px solid black;background:blue"></div>',['css-box-sizing'])
add('text-basic','<p>Hello Lizard. Ordinary email text.</p><p><strong>Bold</strong> and <em>italic</em> and <span style="color:red">red</span>.</p>',['html-p','html-strong','css-font-weight'])
add('text-wrap','<div style="width:200px">The quick brown fox jumps over the lazy dog. This is a narrow message.</div>',['css-white-space','css-font-size'])
add('overflow-anywhere-kerning','<div style="width:101px;font-size:14px;overflow-wrap:anywhere;text-indent:9px">Invoice42AccountResetTokenNeedsReview</div>',['css-overflow-wrap','css-text-indent','css-font-size'],width=320,height=240)
add('break-all-negative-letter-spacing','<div style="width:137px;word-break:break-all;letter-spacing:-1px">Alpha  beta gamma-delta epsilon zeta.</div>',['css-word-break','css-letter-spacing','css-width'],width=280,height=220)
add('rtl-negative-indent','<div style="width:101px;direction:rtl;letter-spacing:-1px;text-indent:-4px">Alpha  beta gamma-delta epsilon zeta.</div>',['css-direction','css-letter-spacing','css-text-indent'],width=320,height=240)
add('overlong-end-safe','<div style="width:137px;font-size:14px;white-space:nowrap;text-align:end">Alpha  beta gamma-delta epsilon zeta.</div>',['css-white-space','css-text-align','css-font-size'])
add('capitalize-hyphenated-nowrap','<div style="white-space:nowrap;text-transform:capitalize">Alpha  beta gamma-delta epsilon zeta.</div>',['css-white-space','css-text-transform'],width=480,height=360)
add('rtl-overlong-alignment','<div dir="rtl" style="width:320px;text-align:end">Invoice42AccountResetTokenNeedsReview</div><div dir="rtl" style="width:320px;text-align:center">Invoice42AccountResetTokenNeedsReview</div>',['css-white-space','css-text-align','css-direction'],width=320,height=240)
add('text-align','<div style="width:300px;text-align:center">Centered text</div><div style="width:300px;text-align:right">Right text</div>',['css-text-align'])
add('text-align-fractional','<div style="width:314px;text-align:center;line-height:22px"><span style="display:inline-block;width:137.65px;height:18px;background:#369"></span></div><div dir="rtl" style="width:314px;text-align:center;line-height:22px"><span style="display:inline-block;width:137.65px;height:18px;background:#963"></span></div>',['css-text-align','css-display','css-width','css-direction'])
add('heading-relative-margins','<style>body{font:14px/22px "DejaVu Sans"}</style><div style="height:28px"></div>\n<h2 style="visibility:hidden">Weekly account summary</h2>\n<div style="height:20px;background:#def"></div>',['html-heading','css-margin','css-font-size','css-line-height','css-visibility'])
add('text-pre','<pre style="margin:0;font:16px/24px \'DejaVu Sans Mono\'">one  two\nthree</pre>',['html-pre','css-white-space'])
add('text-decoration','<p><span style="text-decoration:underline;color:blue">Underlined</span> <del>Deleted</del></p>',['css-text-decoration','html-del'])
add('table-fixed','<table style="table-layout:fixed;width:300px;border-spacing:0"><tr><td style="width:100px;height:40px;background:#aaccee"></td><td style="background:#88bbdd"></td></tr></table>',['html-table','css-table-layout','css-border-spacing'])
add('fixed-empty-percent-rounding','<div dir="rtl"><table style="table-layout:fixed;width:61.95px;border-spacing:4px"><tr><td style="width:50%"></td><td style="width:50%"></td></tr></table></div>',['html-table','css-table-layout','css-border-spacing','css-unit-percent','css-direction'],width=600,height=480)
add('auto-percent-app-unit-remainder','<table style="width:116.9833px;border-spacing:4px"><tr><td style="width:50%"></td><td style="width:50%">x</td></tr></table>',['html-table','css-border-spacing','css-unit-percent'],width=320,height=240)
add('auto-percent-min-content-floor','<table><tr><td style="width:34%"></td><td>x x <a href="#details">details</a></td></tr><tr><td>x x <a href="#details">details</a></td></tr></table>',['html-table','css-unit-percent','html-anchor-links'],width=600,height=480)
add('table-span','<table style="width:300px;border-spacing:4px"><tr><td colspan="2" style="height:30px;background:blue"></td></tr><tr><td style="height:40px;background:green"></td><td style="background:red"></td></tr></table>',['html-table','css-border-spacing'])
add('table-rowspan','<table style="width:300px;border-spacing:2px"><tr><td rowspan="2" style="width:100px;background:blue"></td><td style="height:30px;background:green"></td></tr><tr><td style="height:40px;background:red"></td></tr></table>',['html-table'])
add('table-text','<table style="width:400px;border-spacing:0"><tr><th>Name</th><th>Price</th></tr><tr><td>Widget</td><td>$12.00</td></tr></table>',['html-table','css-vertical-align'])
add('parser-table-repair','<table><td>A<td>B</table>after',['html-table','html-comments'])
add('parser-foster','<table>outside<tr><td>inside</td></tr></table>',['html-table'])
add('parser-foster-overflow','<style>table,td{border:1px solid #222;border-collapse:collapse}</style><table><div style="width:31px;height:13px;background:#b65">Foster</div><tr><td>Cell</table>',['html-table','css-border-collapse','css-overflow'])
add('parser-adoption','<p><b>one<i>two</b>three</i>four',['html-p','html-strong'])
add('entities','<p>&amp; &lt; &#x1f600; &nbsp; &#169;</p>',['html-p'])
add('float','<div style="float:left;width:80px;height:60px;background:blue"></div><div>Text beside the floating image. More text follows here.</div>',['css-float'])
add('clear','<div style="float:left;width:80px;height:60px;background:blue"></div><div style="clear:both;width:100px;height:20px;background:green"></div>',['css-clear','css-float'])
add('float-unbreakable-clearance','<div style="width:110px;padding:4px"><span style="float:left;width:56px;height:36px;margin:0 8px 4px 0;background:#345"></span>x <span dir="rtl">x</span> <a href="#details">details</a><div style="clear:both;height:1px"></div></div>',['css-float','css-clear','html-anchor-links','css-white-space'],width=320,height=240)
add('inline-block','<span style="display:inline-block;width:100px;height:50px;background:blue"></span><span style="display:inline-block;width:80px;height:30px;background:green"></span>',['css-display'])
add('lists','<ul style="margin:0"><li>First</li><li>Second</li></ul><ol start="3" style="margin:0"><li>Third</li></ol>',['html-lists','css-list-style-type'])
add('empty-list-item','<ul style="margin:0"><li>First</li><li></li></ul>',['html-lists','css-list-style-type','css-line-height'])
add('rtl-list-logical-padding','<ul dir="rtl" style="width:306px;margin:0;padding-left:28px"><li style="height:24px;background:#def"></li></ul>',['html-lists','css-direction','css-padding'])
add('rtl-overconstrained-auto-block','<div dir="rtl" style="width:35px;margin-left:80px"><ul style="margin:0;padding-left:28px"><li style="height:24px;background:#def"></li></ul></div>',['html-lists','css-direction','css-padding','css-width'])
add('decimal-list-fractional-flow','<style>ul{margin:0;list-style-type:decimal}.i{display:inline-block;width:27px;height:31px;vertical-align:3px}</style><ul><li>First <span class="i"></span> tail</li><li><span>Second wrapped item text</span></li></ul>',['html-lists','css-list-style-type','css-display','css-vertical-align'])
add('disc-list-empty-inline-box','<style>.i{display:inline-block;width:49px;height:9px;vertical-align:-2px}</style><ul><li>First <span class="i"></span> tail</li><li><span>Second wrapped item text</span></li></ul>',['html-lists','css-display','css-vertical-align'])
add('disc-list-sub-inline-box','<style>.i{display:inline-block;width:11px;vertical-align:sub}</style><ul><li>First <span class="i"></span> tail</li><li><span>Second wrapped item text</span></li></ul>',['html-lists','css-display','css-vertical-align'])
add('disc-list-super-inline-box','<style>.i{display:inline-block;width:11px;vertical-align:super}</style><ul><li>First <span class="i"></span> tail</li><li><span>Second wrapped item text</span></li></ul>',['html-lists','css-display','css-vertical-align'],width=320,height=240)
add('painted-empty-super-inline','<style>.i{display:inline-block;width:27px;vertical-align:super;border:1px solid #321}</style><ul><li>First <span class="i"></span> tail</li><li><span>Second wrapped item text</span></li></ul>',['html-lists','css-display','css-vertical-align','css-border'],width=320,height=240)
add('sized-empty-super-inline','<style>.i{display:inline-block;width:49px;height:19px;vertical-align:super}</style><ul><li>First <span class="i"></span> tail</li><li><span>Second wrapped item text</span></li></ul>',['html-lists','css-display','css-width','css-height','css-vertical-align'],width=600,height=480)
add('sized-empty-sub-inline','<style>.i{display:inline-block;width:11px;height:31px;vertical-align:sub}</style><ul><li>First <span class="i"></span> tail</li><li><span>Second wrapped item text</span></li></ul>',['html-lists','css-display','css-width','css-height','css-vertical-align'],width=600,height=480)
add('rtl','<div dir="rtl" style="width:300px">مرحبا hello שלום</div>',['html-dir','css-direction'])
add('logical','<div style="width:100px;height:40px;padding-inline:10px 20px;margin-inline-start:30px;background:green"></div>',['css-padding-inline-start-end','css-margin-inline-start-end'])
add('rtl-auto-max-width','<div dir="rtl" style="width:360px"><div style="max-width:90%;height:24px;background:#369"></div></div>',['css-direction','css-max-width','css-width'])
add('gradient','<div style="width:200px;height:100px;background-image:linear-gradient(to right,red,blue)"></div>',['css-linear-gradient'])
add('visibility','<div style="height:30px;visibility:hidden;background:red">hidden</div><div style="height:20px;background:green"></div>',['css-visibility'])
add('opacity','<div style="width:100px;height:50px;background:red;opacity:.5"></div>',['css-opacity'])

import base64,io
from PIL import Image
tile=Image.new('RGBA',(8,4));tile.putdata([(255,0,0,255)if x<4 and y<2 else(0,128,0,255)if y<2 else(0,0,255,255)if x<4 else(0,0,0,0)for y in range(4)for x in range(8)]);buffer=io.BytesIO();tile.save(buffer,format='PNG');uri='data:image/png;base64,'+base64.b64encode(buffer.getvalue()).decode()
add('calc-width','<div style="width:calc(50% - 20px);height:40px;background:green"></div>',['css-unit-calc','css-unit-percent'])
add('calc-scale','<div style="width:calc((100px + 2em) / 2);height:40px;background:green"></div>',['css-unit-calc','css-unit-em'])
add('unit-rem','<style>html{font-size:20px}</style><div style="width:2rem;height:1em;background:green"></div>',['css-unit-rem','css-unit-em'])
add('font-zero','<div style="font-size:0;line-height:0">invisible<span style="display:inline-block;width:80px;height:30px;background:green"></span></div>',['css-font-size','css-line-height','css-display'])
add('lineheight-inherit','<div style="line-height:1.5"><span style="font-size:32px">Big text</span></div>',['css-line-height','css-font-size'])
add('inline-highlight','<p>Text <span style="background:#ffe080">highlighted words</span> after.</p>',['css-background-color','html-span'])
add('font-arial','<p style="font-family:Arial,sans-serif">Arial-compatible text.</p>',['css-font'])
add('nested-email-table','<table width="600" style="margin:0 auto;border-spacing:0"><tr><td style="padding:0"><table width="100%" style="border-spacing:0"><tr><td width="200" style="height:40px;background:#88aaff"></td><td style="background:#aaff88"></td></tr></table></td></tr></table>',['html-table','html-width','css-width'])
add('constrained-presentational-width','<style>table{border-spacing:0}.container{display:block;max-width:320px;margin:0 auto;padding:16px}</style><table><tr><td></td><td class="container" width="600"><div style="width:320px">Constrained content</div></td><td></td></tr></table>',['html-table','html-width','css-display','css-max-width','css-padding'],width=360,height=260)
add('cellpadding','<table width="300" cellpadding="10" cellspacing="0"><tr><td style="height:30px;background:#aaccff"></td><td style="background:#88aacc"></td></tr></table>',['html-cellpadding','html-cellspacing','html-table'])
add('table-collapse','<table style="width:300px;border-collapse:collapse"><tr><td style="height:30px;border:2px solid black;background:#aaccff"></td><td style="border:2px solid black;background:#88aacc"></td></tr></table>',['css-border-collapse','html-table'])
add('rtl-nested-table','<table dir="rtl" style="width:300px;border-collapse:collapse"><tr><td><table><tr><td style="width:60px;height:20px;background:red"></td><td style="width:40px;background:blue"></td></tr></table></td></tr></table>',['html-table','html-dir','css-direction','css-border-collapse','css-border-spacing'])
add('image-native',f'<img style="display:block" src="{uri}" width="8" height="4">',['html-img','image-png'])
add('image-data',f'<img src="{uri}" width="80" height="40">',['html-img','image-base64','image-png'])
add('image-opacity-53',f'<img alt="pixel" src="{uri}" style="width:53px;height:53px;opacity:.6">',['html-img','image-base64','image-png','css-width','css-height','css-opacity'])
add('image-auto-81',f'<img src="{uri}" style="width:81px">',['html-img','image-base64','image-png','css-width'])
add('image-contain-37',f'<img src="{uri}" style="width:37px;object-fit:contain">',['html-img','image-base64','image-png','css-object-fit'])
add('image-large-origin-phase',f'<span style="display:inline-block;width:739px"></span><img src="{uri}" width="48" height="24">',['html-img','image-base64','image-png','css-display','css-width'])
add('image-positioned',f'<div style="padding:20px"><img src="{uri}" width="80" height="40"></div>',['html-img','css-padding'])
add('image-block',f'<img style="display:block" src="{uri}" width="80" height="40"><div style="width:80px;height:20px;background:green"></div>',['html-img','css-display'])
add('object-contain',f'<img src="{uri}" style="width:80px;height:80px;object-fit:contain">',['css-object-fit','html-img'])
add('object-cover',f'<img src="{uri}" style="width:80px;height:80px;object-fit:cover;object-position:right center">',['css-object-fit','css-object-position'])
add('background-repeat',f'<div style="width:80px;height:40px;background-image:url({uri})"></div>',['css-background-image','css-background-repeat'])
add('background-position',f'<div style="width:80px;height:40px;background-image:url({uri});background-repeat:no-repeat;background-position:center"></div>',['css-background-position','css-background-repeat'])
add('background-cover',f'<div style="width:80px;height:80px;background-image:url({uri});background-repeat:no-repeat;background-size:cover;background-position:center"></div>',['css-background-size','css-background-position'])
add('background-clip','<div style="width:80px;height:40px;padding:10px;border:5px solid black;background:red;background-clip:content-box"></div>',['css-background-clip','css-background-color'])
add('legacy-font','<font color="red" face="Arial" size="4">Legacy presentation</font>',['css-font','html-width'])
add('css-comments','<style>div/**/.x{width:100px;height:40px;background:/*comment*/green}</style><div class="x"></div>',['css-comments'])
add('initial-value','<div style="width:100px;width:initial;height:40px;background:green"></div>',['css-unit-initial'])
add('negative-calc','<div style="width:calc(10px - 30px);height:40px;background:green"></div>',['css-unit-calc'])
add('nested-opacity','<div style="opacity:.5"><div style="width:80px;height:40px;background:red"></div><div style="width:80px;height:20px;background:blue"></div></div>',['css-opacity'])
add('css-wide-inherit','<div style="width:180px;color:red;padding:8px"><p style="width:inherit;color:unset;padding:initial">Inherited text</p></div>',['css-unit-initial','html-style'])
add('fixed-table-overflow','<table style="table-layout:fixed;width:300px;border-spacing:0"><tr><td style="width:80px;overflow:hidden;white-space:nowrap">ExtremelyLongUnbreakableContent</td><td>Other</td></tr><tr><td>Next</td><td style="width:500px">Wide later row</td></tr></table>',['css-table-layout','html-table','css-overflow'])
add('nested-fixed-table-intrinsic','<table style="width:100%;border-collapse:collapse"><tr><td><table style="table-layout:fixed;width:100%;border-collapse:collapse"><tr><td style="width:34%;padding:5px;border:1px solid #789"></td><td style="padding:5px;border:1px solid #789">Alpha beta gamma-delta needs attention.</td></tr></table></td></tr></table>',['css-table-layout','html-table','css-width'])
add('percent-fixed-table-auto-wrapper','<table><tr><td><div><table><tr><td></td><td><table style="width:100%;table-layout:fixed;border-collapse:collapse"><tr><td></td><td>x <a href="#details">details</a></td></tr><tr><td>x x <a href="#details">details</a></td></tr></table></td></tr></table></div></td></tr></table>',['css-table-layout','html-table','css-width','html-anchor-links'],width=360,height=260)
add('rtl-overflow-anywhere-table','<div dir="rtl" style="width:83.2667px"><table style="width:100%;table-layout:auto;border-collapse:collapse;background:#f6f7f8"><tr><td rowspan="2" style="width:34%;padding:5px;border:1px solid #789"><p style="margin:3px 0;overflow-wrap:anywhere">The project update includes three changes. <span dir="rtl">مرحبا אבגדה</span></p></td><td style="padding:5px;border:1px solid #789"><span dir="rtl">مرحبا بالعالم sample</span></td></tr><tr><td style="padding:5px;border:1px solid #789">x <span dir="rtl">x</span></td></tr></table></div>',['html-table','css-overflow-wrap','css-direction','css-width'],width=320,height=1200)
add('linked-image-opacity',f'<a href="https://example.invalid/"><img src="{uri}" style="opacity:0;display:block;width:80px;height:40px"></a><p>Visible</p>',['css-opacity','html-img','html-anchor-links'])
add('inline-image-link-box',f'x <a href="https://example.invalid/"><img alt="Details" src="{uri}"></a>',['html-img','html-anchor-links','css-vertical-align'],width=320,height=240)
add('wrapped-link','<div style="width:180px"><a href="https://example.invalid/">A wrapped link across several lines of ordinary email text.</a></div>',['html-anchor-links','css-white-space'])
add('offscreen-inline-link-rect','<div style="margin-left:563.0667px;white-space:nowrap"><a href="https://example.invalid/">details</a></div>',['html-anchor-links','css-white-space','css-margin'],width=600,height=480)
add('empty-cells','<table style="width:200px;empty-cells:hide;border-spacing:4px"><tr><td style="border:2px solid red;background:blue;height:30px"></td><td style="border:2px solid green">x</td></tr></table>',['css-empty-cells','html-table'])
add('author-outline','<div style="margin:20px;width:100px;height:40px;outline:3px solid blue;outline-offset:4px;background:#eee"></div>',['css-outline'])
add('ellipsis','<div style="width:120px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">The quick brown fox jumps over the lazy dog.</div>',['css-text-overflow','css-overflow'])
add('border-style-default-width','<div style="width:100px;height:40px;border-style:solid;border-color:green"></div>',['css-border'])
add('border-outset-black','<div style="width:100px;height:40px;border-top:3px outset black"></div>',['css-border'])
add('bidi-isolate-wrap','<div dir="rtl" style="width:180px">Invoice 42 is available now <span dir="rtl">x</span> <span>details</span></div>',['html-dir','css-direction','html-span','css-white-space'])
add('bidi-neutral-wrap','<div dir="rtl" style="width:106.733px">Invoice 42 is available in your account. <span dir="rtl">مرحبا אבגדה</span></div>',['html-dir','css-direction','html-span','css-white-space'])
add('float-margin-cell','<table><tr><td><div style="float:right;width:48px;height:24px;margin:0 8px 4px 0;background:#369"></div></td></tr></table>',['html-table','css-float','css-margin'])
add('auto-width-float-shrink-to-fit','<div style="width:96px;padding:11px;box-sizing:border-box"><span style="float:left;min-width:25px;margin:3px 5px;padding:2px 4px;border:1px solid #a34;box-sizing:border-box">Alpha beta</span><div style="height:25px"></div></div>',['css-float','css-width','css-min-width','css-margin','css-padding','css-border'],width=600,height=480)
add('oversized-right-float-margin','<div style="width:69px;padding:4px"><img src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAgAAAAECAYAAACzzX7wAAAAI0lEQVR4nGP8z8DwnwEJMDYwoAAmBgKAkYHh/380IUaSTAAAurEEhuaPW40AAAAASUVORK5CYII=" style="float:right;width:48px;margin:0 8px 4px 0;border:2px solid #345;padding:2px">x</div>',['html-img','css-float','css-margin','css-padding','css-border'],width=320,height=240)
retain('fuzz-float-margins',['css-float','css-margin'])
retain('fuzz-inline-vertical-align',['css-display','css-vertical-align','css-list-style-type'])
retain('fuzz-parser-caption',['html-table'])
retain('fuzz-image-border-box',['html-img','css-box-sizing','css-padding'])
retain('fuzz-table-rowspan',['html-table','css-table-layout'])
retain('fuzz-inline-block-auto',['css-display','css-width'])
retain('fuzz-transform-wrap',['css-text-transform','css-word-break'])
retain('fuzz-inline-image-baseline',['html-img','css-object-fit','css-vertical-align'])
retain('fuzz-float-clearance',['css-float','css-clear','css-margin'])
retain('fuzz-inline-margins',['css-display','css-margin'])
retain('fuzz-overflow-anywhere-bidi',['css-overflow-wrap','css-direction'])
retain('fuzz-inside-roman',['css-list-style-type','css-list-style-position'])
retain('fuzz-table-cell-width',['html-table','css-width'])
retain('fuzz-empty-inline-block',['css-display','css-width','css-list-style-type'])
retain('fuzz-inline-shrink-margins',['css-display','css-width','css-max-width','css-margin','css-padding'])
retain('fuzz-empty-inline-alpha',['css-display','css-width','css-list-style-type'])
retain('fuzz-inline-percent-containing',['css-display','css-width','css-max-width','css-unit-percent','css-unit-calc'])
# Fixture-authored raster regions: independent of Lizard's reported boxes.
# Keep document geometry/alpha and every pixel outside these regions exact.
image_regions = {
    'image-data': [0, 0, 80, 40],
    'image-opacity-53': [0, 0, 53, 53],
    'image-positioned': [20, 20, 80, 40],
    'image-block': [0, 0, 80, 40],
    'object-contain': [0, 20, 80, 40],
    'object-cover': [0, 0, 80, 80],
    'background-cover': [0, 0, 80, 80],
}
image_reasons = {
    'image-opacity-53': 'The same 8x4 PNG is enlarged to 53x53 and composited at 60% opacity. Allow one-channel-unit flat-field differences and limited filtering differences at reference-derived image edges; this rectangle contains raster media only. Source/DOM/layout, text/link trace, alpha and all surrounding pixels remain exact.',
}
for case in cases:
    if case['name'] in image_regions:
        case['image_raster_tolerance'] = {
            'regions': [image_regions[case['name']]],
            'edge_radius': 1,
            'edge_threshold': 8,
            'max_edge_channel_delta': 32,
            'max_flat_channel_delta': 1,
            'max_mean_channel_delta': 3.0,
            'reason': image_reasons.get(case['name'], 'Isolated enlargement of the same 8x4 PNG. Allow limited media filtering precision differences at reference-derived image edges; this rectangle contains raster media only. Source/DOM/layout, text/link trace, alpha and all surrounding pixels remain exact.'),
        }
(OUT/'manifest.json').write_text(json.dumps({'version':1,'defaults':{'max_difference':0,'max_pixels':0},'cases':cases},indent=2)+'\n')
print(len(cases),'fixtures generated')
