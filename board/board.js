"use strict";
const $ = id => document.getElementById(id);
const buttons = [...document.querySelectorAll("[data-mode]")];
const titles = ["Шифрлау","Қолтаңба","Хабардың мерзімі"];
const hints = ["Әр жібергенде жаңа AES кілті мен IV жасалады. RSA-OAEP осы кілтті алушыға орайды.",
 "Бір бит өзгерген сынақ көшірмесін жіберушінің ашық кілтімен тексеріңіз.",
 "Сынақ сағатын 6 минутқа алға жылжытыңыз. Бұл көрмеде хабар 5 минутқа жарамды."];
const alg = {name:"RSA-OAEP",hash:"SHA-256"};
const signing = {name:"RSASSA-PKCS1-v1_5",hash:"SHA-256"};
const rsa = {modulusLength:2048,publicExponent:new Uint8Array([1,0,1])};
const enc = new TextEncoder(), dec = new TextDecoder();
const base64 = data => btoa(String.fromCharCode(...data));
const samples = ["Жәрмеңкеде сағат үште кездесеміз.","Әсел, көрме залы ашылды.","Таныстырылым сағат он екіде басталады."];
let sender,receiver,packet,mode=0,altered=false,aged=false,busy=false,auto=null,version=0,shown="",run=0;
function body(p, c){return enc.encode(JSON.stringify(["QBOARD1","Нұрсұлтан","Әсел",p.time,base64(p.iv),base64(p.wrapped),base64(c)]));}
async function seal(text){
 const aes=await crypto.subtle.generateKey({name:"AES-GCM",length:256},true,["encrypt","decrypt"]);
 const iv=crypto.getRandomValues(new Uint8Array(12));
 const encrypted=new Uint8Array(await crypto.subtle.encrypt({name:"AES-GCM",iv},aes,enc.encode(text)));
 const wrapped=new Uint8Array(await crypto.subtle.wrapKey("raw",aes,receiver.publicKey,alg.name));
 const p={time:Date.now(),iv,wrapped,encrypted};
 p.sig=await crypto.subtle.sign(signing.name,sender.privateKey,body(p,encrypted));
 return p;
}
function controls(){
 $("num").textContent="0"+(mode+1)+" / 03";$("title").textContent=titles[mode];$("hint").textContent=hints[mode];
 $("action").textContent= mode===0?"Хабарды шифрлау →":mode===1?(altered?"Түпнұсқаны тексеру":"1 битті өзгертіп тексеру"):(aged?"Қазіргі уақытқа оралу":"Сағатты +6 минутқа жылжыту");
 buttons.forEach((b,i)=>b.setAttribute("aria-pressed",i===mode));
}
async function show(issue=false){
 if(!sender||busy)return;
 busy=true;$("action").disabled=true;buttons.forEach(b=>b.disabled=true);const request=++version;
 try{
  const text=$("msg").value.trim();
  if(!text)throw Error("Алдымен жіберілетін мәтінді жазыңыз.");
  if(issue||!packet||text!==shown){packet=await seal(text);shown=text;}
  const c=packet.encrypted.slice();
  if(mode===1&&altered)c[0]^=1;
  const valid=await crypto.subtle.verify(signing.name,sender.publicKey,packet.sig,body(packet,c));
  const seconds=Math.max(0,Math.floor((Date.now()+(mode===2&&aged?360000:0)-packet.time)/1000));
  const fresh=seconds<=300;const ok=valid&&fresh;
  let result;
  if(!valid)result="×  Қабылданбады. Қолтаңба өзгерген дерекке сәйкес келмейді.";
  else if(!fresh)result="×  Қабылданбады. Хабар жасы "+seconds+" секунд, шегі 300 секунд.";
  else if(mode===1)result="✓  Жіберушінің қолтаңбасы расталды.";
  else if(mode===2)result="✓  Хабар мерзімі жарамды · "+seconds+" секунд.";
  else{
   const aes=await crypto.subtle.unwrapKey("raw",packet.wrapped,receiver.privateKey,alg.name,{name:"AES-GCM"},false,["decrypt"]);
   const clear=await crypto.subtle.decrypt({name:"AES-GCM",iv:packet.iv},aes,c);
   result="Әсел оқыған хабар: «"+dec.decode(clear)+"»";
  }
  if(request!==version)return;
  $("cipher").textContent=base64(c);$("verdict").textContent=result;$("verdict").classList.toggle("bad",!ok);
  draw(ok);controls();
 }catch(ex){$("verdict").textContent=ex.message;$("verdict").classList.add("bad");}
 finally{busy=false;$("action").disabled=false;buttons.forEach(b=>b.disabled=false);}
}
function draw(ok=true){
 const canvas=$("flow"),w=canvas.clientWidth,h=canvas.clientHeight;
 const d=window.devicePixelRatio||1;canvas.width=w*d;canvas.height=h*d;
 const ctx=canvas.getContext("2d");ctx.scale(d,d);
 ctx.fillStyle="#29404b";for(let x=7;x<w;x+=17)for(let y=10;y<h-8;y+=17)ctx.fillRect(x,y,1.3,1.3);
 const xs=[w*.14,w*.5,w*.86],y=h*.46;
 ctx.strokeStyle="#69878c";ctx.lineWidth=2;ctx.setLineDash([5,7]);ctx.beginPath();ctx.moveTo(xs[0],y);ctx.lineTo(xs[2],y);ctx.stroke();ctx.setLineDash([]);
 const nodes=[["Н","Жіберуші"],["","Шифрланған пакет"],[ok?"Ә":"×",ok?"Алушы":"Қабылданбады"]];
 xs.forEach((x,i)=>{ctx.fillStyle=i===1?"#ceef79":i===2&&!ok?"#ffc2ac":"#233d47";ctx.beginPath();ctx.roundRect(x-27,y-25,54,50,12);ctx.fill();
 ctx.fillStyle=i===1?"#132c2b":"#f8faec";ctx.textAlign="center";ctx.font="bold 24px sans-serif";ctx.fillText(nodes[i][0],x,y+8);
 if(i===1){ctx.strokeStyle="#173633";ctx.lineWidth=2.5;ctx.strokeRect(x-13,y-9,26,18);ctx.beginPath();ctx.moveTo(x-13,y-9);ctx.lineTo(x,y+1);ctx.lineTo(x+13,y-9);ctx.stroke();}
 ctx.font="14px sans-serif";ctx.fillStyle="#d6e5e3";ctx.fillText(nodes[i][1],x,y+50);});
}
function stop(){clearInterval(auto);auto=null;$("auto").textContent="▷ Автокөрсетілім";$("auto").setAttribute("aria-pressed",false);}
function select(i){mode=i;altered=false;aged=false;controls();}
buttons.forEach((b,i)=>b.onclick=()=>{stop();select(i);show();});
$("action").onclick=()=>{stop();if(mode===1)altered=!altered;if(mode===2)aged=!aged;show(mode===0);};
$("msg").oninput=()=>{stop();altered=false;aged=false;controls();$("verdict").textContent="Жаңа мәтінді тексеру үшін батырманы басыңыз.";$("cipher").textContent="—";};
$("auto").onclick=()=>{if(auto){stop();return;}run=0;
 const next=()=>{if(busy)return;const phase=run%5;select(phase===0?0:phase<=2?1:2);if(phase===0)$("msg").value=samples[Math.floor(run/5)%samples.length];altered=phase===2;aged=phase===4;controls();show(phase===0);run++;};
 next();auto=setInterval(next,5000);$("auto").textContent="Ⅱ Көрсетілімді тоқтату";$("auto").setAttribute("aria-pressed",true);};
$("full").onclick=async()=>{try{if(document.fullscreenElement)await document.exitFullscreen();else await document.documentElement.requestFullscreen();}catch{$("verdict").textContent="Толық экран үшін F11 басыңыз.";}};
document.onfullscreenchange=()=>$("full").textContent=document.fullscreenElement?"⛶ Кішірейту":"⛶ Толық экран";
new ResizeObserver(()=>draw(!$("verdict").classList.contains("bad"))).observe($("flow"));
(async()=>{controls();$("action").disabled=true;$("auto").disabled=true;
 try{if(!window.crypto?.subtle)throw Error("Бұл браузерде Web Crypto қолжетімсіз. Chrome немесе Edge арқылы index.html ашыңыз.");
 [receiver,sender]=await Promise.all([crypto.subtle.generateKey({...alg,...rsa},false,["wrapKey","unwrapKey"]),crypto.subtle.generateKey({...signing,...rsa},false,["sign","verify"])]);
 await show(true);$("auto").disabled=false;}catch(ex){$("verdict").textContent=ex.message;}})();
