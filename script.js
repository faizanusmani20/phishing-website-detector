var SHORT=["bit.ly","tinyurl.com","t.co","goo.gl","is.gd","cutt.ly","ow.ly"];
var WORDS=["login","verify","update","secure","account","banking","password"];
function isIP(h){var m=h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);return !!m&&m.slice(1).every(function(x){return +x<=255})}
var BRANDS={paypal:["paypal.com"],google:["google.com","google.co.in","goo.gl"],amazon:["amazon.com","amazon.in","amazon.co.uk"],microsoft:["microsoft.com","live.com","office.com","microsoftonline.com"],apple:["apple.com","icloud.com"],facebook:["facebook.com","fb.com"],instagram:["instagram.com"],netflix:["netflix.com"],whatsapp:["whatsapp.com"],linkedin:["linkedin.com"],paytm:["paytm.com"],phonepe:["phonepe.com"],flipkart:["flipkart.com"],hdfcbank:["hdfcbank.com"],icicibank:["icicibank.com"]};
var TLDS=["tk","ml","ga","cf","gq","xyz","top","click","zip","mov","icu","buzz","cfd","sbs","rest","support","work","country","stream"];
function regDomain(h){var l=h.split(".");if(l.length<=2)return h;var t=l.slice(-2).join(".");return ["co.uk","co.in","com.au","org.in","net.in","ac.in","gov.in","com.br","co.jp"].indexOf(t)>-1?l.slice(-3).join("."):t}
function lev(a,b){var d=[],i,j;for(i=0;i<=a.length;i++)d[i]=[i];for(j=1;j<=b.length;j++)d[0][j]=j;for(i=1;i<=a.length;i++)for(j=1;j<=b.length;j++)d[i][j]=Math.min(d[i-1][j]+1,d[i][j-1]+1,d[i-1][j-1]+(a[i-1]===b[j-1]?0:1));return d[a.length][b.length]}
function fold(s){return s.replace(/rn/g,"m").replace(/vv/g,"w").replace(/0/g,"o").replace(/1/g,"l").replace(/3/g,"e").replace(/5/g,"s")}
function analyze(raw){
  raw=String(raw).trim();
  if(!raw)return{error:"Please enter a URL."};
  var cand=raw.indexOf("://")>-1?raw:"https://"+raw,u;
  try{u=new URL(cand)}catch(e){return{error:"Enter a valid domain or URL."}}
  var host=(u.hostname||"").toLowerCase();
  if(!host||(host.indexOf(".")<0&&host!=="localhost"))return{error:"Enter a valid domain or URL."};
  var lc=cand.toLowerCase(),sch=u.protocol.replace(":","").toLowerCase();
  var m=WORDS.filter(function(w){return lc.indexOf(w)>-1}).sort();
  var reg=regDomain(host),sld=reg.split(".")[0],brand="",look="",tld=host.split(".").pop();
  if(!isIP(host)){Object.keys(BRANDS).forEach(function(b){
    if(BRANDS[b].indexOf(reg)>-1)return;
    if(!brand&&host.indexOf(b)>-1)brand=b;
    var fs=fold(sld);if(!look&&(fs===b||(b.length>=6&&sld.length>=5&&lev(fs,b)===1)))look=b})}
  var C=[
   {l:"HTTPS absent",p:15,f:sch!=="https",r:"URL does not use HTTPS"},
   {l:"IP-address host",p:20,f:isIP(host),r:"Hostname is an IP address"},
   {l:"Long URL",p:10,f:cand.length>75,r:"URL is unusually long"},
   {l:"Many subdomains",p:10,f:host.split(".").length>3,r:"Hostname contains many subdomains"},
   {l:"Suspicious words",p:10,f:m.length>0,r:"URL contains suspicious words: "+m.join(", ")},
   {l:"@ symbol",p:15,f:cand.indexOf("@")>-1,r:"URL contains an @ symbol"},
   {l:"Hyphen in host",p:5,f:host.indexOf("-")>-1,r:"Hostname contains a hyphen"},
   {l:"URL shortener",p:15,f:SHORT.indexOf(host)>-1,r:"URL uses a known shortening service"},
   {l:"Brand impersonation",p:30,f:!!brand,r:"Contains the brand name \u201c"+brand+"\u201d but is not its official domain"},
   {l:"Look-alike spelling",p:30,f:!!look,r:"Domain looks like a misspelling of \u201c"+look+"\u201d"},
   {l:"Risky domain ending",p:15,f:TLDS.indexOf(tld)>-1,r:"Uses a domain ending often abused for phishing (."+tld+")"},
   {l:"Punycode (xn--)",p:20,f:host.indexOf("xn--")>-1,r:"Hostname uses punycode, which can hide look-alike characters"},
   {l:"Embedded redirect",p:15,f:/https?:\/\/|https?%3a/i.test(cand.slice(cand.indexOf("://")+3)),r:"URL contains another link inside it (possible redirect)"}];
  var s=0;C.forEach(function(c){if(c.f)s+=c.p});s=Math.min(s,100);
  var reasons=[0,1,2,3,5,6,4,7,8,9,10,11,12].map(function(i){return C[i]}).filter(function(c){return c.f}).map(function(c){return c.r});
  if(!reasons.length)reasons.push("No warning patterns found in the address text (this is not a safety guarantee)");
  return{url:cand,host:host,score:s,category:s>=60?"High":s>=30?"Medium":"Low",reasons:reasons,checks:C};
}
function el(t,txt,cls){var e=document.createElement(t);if(txt!=null)e.textContent=txt;if(cls)e.className=cls;return e}
function hl(text,cls,par){
  var box=el("span",null,cls);
  text.split(/(login|verify|update|secure|account|banking|password|@)/i).forEach(function(p,i){
    if(!p)return;if(i%2)box.appendChild(el("mark",p));else box.appendChild(document.createTextNode(p))});
  par.appendChild(box);
}
var ADV={Low:"No strong warning signs in the address itself. That does not prove the site is safe: this tool cannot check reputation databases or page content. Never enter passwords from links in messages; type official addresses yourself.",
Medium:"Several warning signs. Avoid the link and open the organisation’s official site by typing its address.",
High:"Many warning signs together. Do not open the link or enter any information; report it as phishing."};
function render(res,box){
  box.textContent="";
  if(res.error){var e=el("div",null,"res");e.style.cssText="display:block;--c:var(--high)";e.appendChild(el("strong","⚠ "+res.error));box.appendChild(e);return}
  var r=el("div",null,"res "+res.category);
  var g=el("div",null,"gauge");
  g.innerHTML='<svg viewBox="0 0 120 120"><circle class="tr" cx="60" cy="60" r="52"/><circle class="fg" cx="60" cy="60" r="52"/></svg>';
  var n=el("div",null,"num");n.appendChild(el("span","0"));n.appendChild(el("small","/ 100"));g.appendChild(n);r.appendChild(g);
  var d=el("div"),h=el("h3",null);h.style.cssText="margin:0 0 6px;font-size:22px";h.appendChild(document.createTextNode("Risk: "));h.appendChild(el("span",res.category,"badge"));d.appendChild(h);
  var sc=el("p");sc.style.margin="2px 0";sc.appendChild(el("strong","Score: "));sc.appendChild(document.createTextNode(res.score+"/100"));d.appendChild(sc);
  var p=el("p");p.style.margin="2px 0 8px";p.appendChild(el("strong","Hostname: "));p.appendChild(document.createTextNode(res.host));d.appendChild(p);
  var a=el("div",null,"anat"),i=res.url.toLowerCase().indexOf(res.host);
  if(i<0){hl(res.url,"d",a)}else{hl(res.url.slice(0,i),"d",a);hl(res.url.slice(i,i+res.host.length),"h",a);hl(res.url.slice(i+res.host.length),"d",a)}
  d.appendChild(a);
  var ih=el("h4","Indicators");ih.style.cssText="margin:10px 0 0";d.appendChild(ih);var ul=el("ul",null,"why");res.reasons.forEach(function(x){ul.appendChild(el("li",x))});d.appendChild(ul);r.appendChild(d);
  var t=el("div",null,"tiles");
  res.checks.forEach(function(c,k){var x=el("div",null,"tile"+(c.f?" on":""));x.appendChild(el("span","RULE "+String(k+1).padStart(2,"0")));x.appendChild(el("b",c.l));x.appendChild(el("small",c.f?"TRIGGERED +"+c.p:"CLEAR ✓"));t.appendChild(x)});
  r.appendChild(t);r.appendChild(el("p",ADV[res.category],"advice"));box.appendChild(r);
  var fg=g.querySelector(".fg"),num=n.firstChild,reduce=matchMedia("(prefers-reduced-motion:reduce)").matches;
  setTimeout(function(){fg.style.strokeDashoffset=326.7*(1-res.score/100)},30);
  if(reduce){num.textContent=res.score;return}
  var st=null;(function tick(ts){st=st||ts;var k=Math.min((ts-st)/900,1);num.textContent=Math.round(res.score*k);if(k<1)requestAnimationFrame(tick)})(performance.now());
}
var f=document.getElementById("f"),inp=document.getElementById("u"),ce=document.getElementById("ce"),out=document.getElementById("out");
f.addEventListener("submit",function(e){
  e.preventDefault();inp.value=inp.value.trim();
  if(!inp.value){ce.style.display="block";out.textContent="";return}
  ce.style.display="none";out.textContent="";
  var s=el("div","▸ Parsing URL…  ▸ Applying 13 rules…  ▸ Scoring…","scan");out.appendChild(s);
  var v=inp.value;setTimeout(function(){var rs=analyze(v);render(rs,out);setRadar(rs);out.scrollIntoView({behavior:"smooth",block:"nearest"})},matchMedia("(prefers-reduced-motion:reduce)").matches?0:700);
});
document.getElementById("clr").addEventListener("click",function(){inp.value="";ce.style.display="none";out.textContent="";setRadar(null);inp.focus()});
["https://www.wikipedia.org","example.com","http://example.com","https://example.com/login","bit.ly/abc123","http://tinyurl.com/x1","https://user@example.com","http://192.168.1.10/login","http://secure-bank-login.example.com","http://paypal-secure-login.verify.account.example.com/update?password=1&token=abcdef@x","hello"].forEach(function(s){
  var b=el("button",s.length>30?s.slice(0,30)+"…":s);b.type="button";b.title=s;
  b.addEventListener("click",function(){inp.value=s;f.requestSubmit()});document.getElementById("chips").appendChild(b)});
function setRadar(r){var rd=document.querySelector(".radar"),lv=r&&!r.error?r.category:"";
  rd.style.setProperty("--rc",lv?"var(--"+({Low:"low",Medium:"med",High:"high"})[lv]+")":"var(--acc)");
  rd.style.setProperty("--sp",lv==="High"?"6s":lv==="Medium"?"12s":"24s")}
var mb=document.getElementById("mode"),classic=true;
try{classic=localStorage.getItem("pd-mode")!=="cyber"}catch(e){}
function paintMode(){document.body.classList.toggle("classic",classic);mb.textContent=classic?"Cyber view":"Classic view";document.getElementById("theme").style.display=classic?"none":""}
mb.addEventListener("click",function(){classic=!classic;try{localStorage.setItem("pd-mode",classic?"classic":"cyber")}catch(e){}paintMode()});
paintMode();
var root=document.documentElement;
document.getElementById("theme").addEventListener("click",function(){
  var light=root.getAttribute("data-theme")==="light"||(root.getAttribute("data-theme")!=="dark"&&matchMedia("(prefers-color-scheme:light)").matches);
  root.setAttribute("data-theme",light?"dark":"light")});
function runTests(){
  var base="https://example.com/",u75=base+Array(75-base.length+1).join("a"),u76=u75+"a";
  var T=[
   ["T1","Empty (blank) input gives error",function(){return analyze("  ").error==="Please enter a URL."}],
   ["T2","https://www.google.com → 0, Low",function(){var r=analyze("https://www.google.com");return r.score===0&&r.category==="Low"}],
   ["T3","http://192.168.1.10/login → 55, Medium",function(){var r=analyze("http://192.168.1.10/login");return r.score===55&&r.category==="Medium"}],
   ["T4","Length 75 vs 76: long rule fires only at 76",function(){return u75.length===75&&analyze(u75).reasons.indexOf("URL is unusually long")<0&&analyze(u76).reasons.indexOf("URL is unusually long")>-1}],
   ["T5","https://user@example.com flags @",function(){return analyze("https://user@example.com").reasons.indexOf("URL contains an @ symbol")>-1}],
   ["T6","Single word “hello” gives error",function(){return analyze("hello").error==="Enter a valid domain or URL."}],
   ["T7","Bare domain gets https://, score 0",function(){var r=analyze("example.com");return r.url.indexOf("https://")===0&&r.score===0}],
   ["T8","bit.ly/abc123 → 15, Low",function(){var r=analyze("bit.ly/abc123");return r.score===15&&r.category==="Low"}],
   ["T9","Score never above 100",function(){return analyze("http://user@a-b.c.d.e.bit.ly/login").score<=100}],
   ["T10","Page renders form and notice",function(){return !!document.getElementById("f")&&!!document.querySelector("footer")}],
   ["T11","Empty submit shows error message",function(){var d=el("div");render(analyze(""),d);return d.textContent.indexOf("Please enter a URL.")>-1}],
   ["T12","192.168.1.10/login result shows “Medium”",function(){var d=el("div");render(analyze("http://192.168.1.10/login"),d);return d.textContent.indexOf("Medium")>-1}],
   ["T13","<script> text creates no script element",function(){var d=el("div");render(analyze("<script>alert(1)<\/script>.com"),d);return !d.querySelector("script")}],
   ["T14","Look-alike paypa1.com is flagged",function(){return analyze("https://paypa1.com/signin").reasons.some(function(x){return x.indexOf("misspelling")>-1})}],
   ["T15","Fake brand domain paypal.com.example.net is flagged",function(){return analyze("https://paypal.com.example.net/").reasons.some(function(x){return x.indexOf("official domain")>-1})&&analyze("https://www.paypal.com/").score===0}]];
  var t=document.getElementById("tt");t.textContent="";var hr=t.insertRow();["ID","TEST","RESULT"].forEach(function(x){hr.appendChild(el("th",x))});
  var ok=0;T.forEach(function(c){var p=false;try{p=c[2]()}catch(e){}if(p)ok++;var r=t.insertRow();r.insertCell().textContent=c[0];r.insertCell().textContent=c[1];var k=r.insertCell();k.textContent=p?"PASS":"FAIL";k.className=p?"pass":"fail"});
  var s=document.getElementById("sum");s.textContent=ok+" / "+T.length+" passed";s.className=ok===T.length?"pass":"fail";
}
document.getElementById("run").addEventListener("click",runTests);
runTests();
