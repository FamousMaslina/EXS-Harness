"""An offline, self-contained view of the measured updater events."""
import json


def display(out, result):
    events = result["events"]
    doc = """<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>C-720 Ultra Zoom · Update replay</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#101719;color:#eef6f5;font:16px system-ui}
main{width:min(720px,92%);margin:7vh auto}header,section,footer{display:flex;justify-content:space-between;align-items:center;gap:14px;flex-wrap:wrap}
header{color:#8fdbc2;font:600 13px monospace;letter-spacing:1px}h1{font-size:clamp(28px,6vw,42px);margin:20px 0 6px}
article{border:1px solid #375252;background:#172426;padding:clamp(16px,5vw,36px);border-radius:16px;margin:32px 0}
#led{display:inline-block;width:12px;height:12px;background:#546261;border-radius:50%;margin-right:8px}
#led.on{background:#ff7052;box-shadow:0 0 12px #ff5b38}#led.blink{animation:blink 1.4s steps(2) infinite}
@keyframes blink{50%{opacity:.15}}b{font:500 15px monospace}strong{font-size:32px}small,p{color:#adbfbe}
#blocks{display:flex;gap:4px;height:48px;margin:16px 0}i{background:#33494b;border-radius:3px}
i.done{background:#77e4bf}#phase{font-size:20px;min-height:54px;margin:30px 0 6px}
button{color:#eaf8f6;background:#23383a;padding:11px 17px;border-radius:8px;font:inherit;border:1px solid #446362;cursor:pointer}
#play{background:#98eccf;color:#142222}input{width:100%;accent-color:#77e4bf;margin:22px 0}
@media(prefers-reduced-motion:reduce){#led.blink{animation:none}}
</style>
<main><header><span>EXS-HARNESS</span><span>OFFLINE REPLAY</span></header>
<h1>C-720 Ultra Zoom</h1><p>Firmware update · <span id="file"></span></p>
<article><section><span><span id="led"></span><b id="lamp"></b></span><strong id="percent"></strong></section>
<div id="blocks"></div><section><small id="bytes"></small><small id="count"></small></section>
<div id="phase" aria-live="polite"></div><b id="pc"></b>
<input type="range" min="0" value="0" aria-label="Update event" id="step">
<footer><button id="back">Previous</button><button id="play">Play</button><button id="next">Next</button></footer>
</article><p>The harness shows verified blocks in a copy of flash memory. Only the card LED reflects
the camera's documented update indicator. Playback speed and blink timing are illustrative.</p>
<small>No camera connected by this replay. No card or device writes.</small></main>
<script>
const data=EVENT_DATA, rows=data.events, $=id=>document.getElementById(id);
let timer, index=0;
$('file').textContent=data.file;
$('step').max=rows.length-1;
function draw(i){
 index=Math.max(0,Math.min(rows.length-1,i));
 const e=rows[index], history=rows.slice(0,index+1), last=history.filter(x=>x.packet).pop();
 const blink=last?.packet==='4f020005';
 $('lamp').textContent=blink?'Card LED blinking':last?'Card LED on':'Awaiting LED command';
 $('led').className=blink?'on blink':last?'on':'';
 $('phase').textContent=blink?'User update verified':e.label;
 $('pc').textContent='ST20  '+e.pc;
 $('percent').textContent=Math.floor(100*e.done/e.total)+'%';
 $('bytes').textContent=e.done/1024+' / '+e.total/1024+' KiB verified';
 $('step').value=index;
 const blocks=rows.filter(x=>x.offset);
 $('count').textContent=blocks.filter(x=>x.done<=e.done).length+' / '+blocks.length+' blocks';
 $('blocks').replaceChildren(...blocks.map((x,j)=>{
   const bar=document.createElement('i');
   bar.style.flex=x.done-(blocks[j-1]?.done||0);
   bar.title=x.offset;
   if(x.done<=e.done)bar.className='done';
   return bar;
 }));
}
function pause(){clearInterval(timer);timer=null;$('play').textContent='Play'}
function play(){
 if(timer)return pause();
 if(index===rows.length-1)draw(0);
 $('play').textContent='Pause';
 timer=setInterval(()=>{draw(index+1);if(index===rows.length-1){pause();$('play').textContent='Replay'}},310);
}
$('step').oninput=e=>{pause();draw(+e.target.value)};
$('play').onclick=play;
$('back').onclick=()=>{pause();draw(index-1)};
$('next').onclick=()=>{pause();draw(index+1)};
draw(0);if(!matchMedia('(prefers-reduced-motion: reduce)').matches)play();
</script></html>"""
    record = json.dumps(dict(events=events, file=result["file"])).replace("<", "\\u003c")
    (out/"update.html").write_text(doc.replace("EVENT_DATA", record), encoding="utf-8")
