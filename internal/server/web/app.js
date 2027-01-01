(function(){
"use strict";
var doc=document;
var main=doc.getElementById("investigation");
var gen=1;
var seq=1;
var authed=true;
var reqMeta=new WeakMap();
var pendingAbort=null;
var lastRowBtn=null;
var autoSearchTimer=0;
var autoSearchNext=false;
var pendingFilterSearch=false;
var lastSearchSnap="";
var AUTO_SEARCH_DEBOUNCE_MS=300;
var pathSegRe=/^[A-Za-z_][A-Za-z0-9_]*$/;
var traceIDRe=/^[0-9a-f]{32}$/;
var utcTimeRe=/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|[+-]\d{2}:\d{2})$/;
var intValRe=/^-?[0-9]+$/;

function clearAutoSearch(){
pendingFilterSearch=false;
if(autoSearchTimer){
if(typeof clearTimeout==="function")clearTimeout(autoSearchTimer);
autoSearchTimer=0;
}
}

function inFiltersForm(el){
while(el&&el!==doc){
if(el.id==="filters")return true;
el=el.parentNode;
}
return false;
}

function predRowHasPath(el){
var cur=el;
while(cur&&cur!==doc&&cur.id!=="filters"){
var cls=cur.className?String(cur.className):"";
if(cls.indexOf("pred-card")!==-1){
var p=cur.querySelector?cur.querySelector('input[name="path"]'):null;
return !!(p&&String(p.value||"").trim()!=="");
}
cur=cur.parentNode;
}
return true;
}

function validPredPath(path){
var segs=path.split(".");
if(segs.length<1||segs.length>8)return false;
var total=0;
for(var i=0;i<segs.length;i++){
var s=segs[i];
if(s.length<1||s.length>128||!pathSegRe.test(s))return false;
total+=s.length;
if(total>512)return false;
}
return true;
}

function canAutoSearch(){
if(!authed)return false;
var filters=doc.getElementById("filters");
if(!filters)return false;
var presetEl=doc.getElementById("time-select");
var preset=presetEl?String(presetEl.value||""):"";
if(preset!=="5m"&&preset!=="15m"&&preset!=="1h"&&preset!=="12h"&&preset!=="24h"){
var fromEl=doc.getElementById("f-from");
var toEl=doc.getElementById("f-to");
var fromVal=fromEl?String(fromEl.value||"").trim():"";
var toVal=toEl?String(toEl.value||"").trim():"";
if(!utcTimeRe.test(fromVal)||!utcTimeRe.test(toVal))return false;
var fromMs=Date.parse(fromVal);
var toMs=Date.parse(toVal);
if(isNaN(fromMs)||isNaN(toMs))return false;
if(fromMs>toMs||(fromMs===toMs&&fromVal>=toVal))return false;
if((toMs-fromMs)>7*24*60*60*1000)return false;
}
var traceEl=doc.getElementById("f-trace-id");
var traceVal=traceEl?String(traceEl.value||""):"";
if(traceVal!==""&&(!traceIDRe.test(traceVal)||traceVal==="00000000000000000000000000000000"))return false;
if(filters.querySelectorAll){
var paths=filters.querySelectorAll('input[name="path"]');
var ops=filters.querySelectorAll('select[name="op"]');
var types=filters.querySelectorAll('select[name="ptype"]');
var vals=filters.querySelectorAll('input[name="pval"]');
for(var i=0;i<paths.length;i++){
var path=String(paths[i].value||"").trim();
if(path==="")continue;
if(!validPredPath(path))return false;
var op=ops[i]?String(ops[i].value||"eq"):"eq";
if(op==="exists"||op==="missing")continue;
var ptype=types[i]?String(types[i].value||"string"):"string";
var pval=vals[i]?String(vals[i].value||""):"";
if(op==="gt"||op==="gte"||op==="lt"||op==="lte"){
if(ptype==="integer"){
if(!intValRe.test(pval.trim()))return false;
continue;
}
if(ptype==="real"){
var trimmedNum=pval.trim();
if(trimmedNum===""||!isFinite(Number(trimmedNum)))return false;
continue;
}
return false;
}
if(op==="prefix"||op==="contains"){
if(ptype!=="string"||pval==="")return false;
continue;
}
if(op!=="eq"&&op!=="neq")return false;
if(ptype==="string")continue;
if(ptype==="null"){
if(op==="neq")return false;
continue;
}
if(ptype==="boolean"){
if(pval!=="true"&&pval!=="false")return false;
continue;
}
if(ptype==="integer"){
if(!intValRe.test(pval.trim()))return false;
continue;
}
if(ptype==="real"){
var trimmed=pval.trim();
if(trimmed===""||!isFinite(Number(trimmed)))return false;
continue;
}
return false;
}
}
return true;
}

function filterSnapshot(){
var filters=doc.getElementById("filters");
if(!filters)return "";
var parts=[];
var sel=doc.getElementById("source-select");
if(sel&&sel.options){
var srcs=[];
for(var s=0;s<sel.options.length;s++){
if(sel.options[s].selected)srcs.push(sel.options[s].value);
}
parts.push("s="+srcs.join(","));
}
var presetEl=doc.getElementById("time-select");
var preset=presetEl?String(presetEl.value||""):"";
parts.push("p="+preset);
if(preset==="custom"||preset===""){
var fromEl=doc.getElementById("f-from");
var toEl=doc.getElementById("f-to");
parts.push("f="+(fromEl?String(fromEl.value||""):""));
parts.push("t="+(toEl?String(toEl.value||""):""));
}
var sevEl=doc.getElementById("severity-select");
parts.push("v="+(sevEl?String(sevEl.value||""):""));
var qbEl=doc.getElementById("f-query-bar");
parts.push("q="+(qbEl?String(qbEl.value||""):""));
var traceEl=doc.getElementById("f-trace-id");
parts.push("tr="+(traceEl?String(traceEl.value||""):""));
if(filters.querySelectorAll){
var exSevs=filters.querySelectorAll("input[name=exact_severity]");
var activeSevs=[];
for(var es=0;es<exSevs.length;es++){if(exSevs[es].value)activeSevs.push(exSevs[es].value);}
parts.push("es="+activeSevs.join(","));
var terms=filters.querySelectorAll('input[name="term"]');
for(var ti=0;ti<terms.length;ti++)parts.push("tm="+String(terms[ti].value||""));
var exTerms=filters.querySelectorAll('input[name="exclude_term"]');
for(var eti=0;eti<exTerms.length;eti++)parts.push("etm="+String(exTerms[eti].value||""));
var paths=filters.querySelectorAll('input[name="path"]');
var ops=filters.querySelectorAll('select[name="op"]');
var types=filters.querySelectorAll('select[name="ptype"]');
var vals=filters.querySelectorAll('input[name="pval"]');
for(var pi=0;pi<paths.length;pi++){
parts.push("pr="+String(paths[pi].value||"")+"|"+(ops[pi]?ops[pi].value:"")+"|"+(types[pi]?types[pi].value:"")+"|"+(vals[pi]?vals[pi].value:""));
}
}
return parts.join("\x1f");
}

function triggerAutoSearch(){
autoSearchTimer=0;
if(!canAutoSearch())return;
var btn=doc.getElementById("btn-search-implicit")||doc.getElementById("btn-search");
if(!btn||!btn.click)return;
btn.disabled=false;
autoSearchNext=true;
try{btn.click();}finally{autoSearchNext=false;}
}

function scheduleAutoSearch(ms){
clearAutoSearch();
if(typeof setTimeout==="function"){
autoSearchTimer=setTimeout(triggerAutoSearch,ms);
}else{
triggerAutoSearch();
}
}

function filterRemovalHadValue(intent){
if(!intent)return false;
if(intent.indexOf("remove_term:")===0){
var ti=parseInt(intent.slice(12),10);
if(!(ti>=0&&ti<=7))return false;
var tel=doc.getElementById("msg-term-"+String(ti+1));
return !!(tel&&String(tel.value||"")!=="");
}
if(intent.indexOf("remove_exclude_term:")===0){
var eti=parseInt(intent.slice(20),10);
if(!(eti>=0&&eti<=7))return false;
var etel=doc.getElementById("exclude-term-"+String(eti+1));
return !!(etel&&String(etel.value||"")!=="");
}
if(intent.indexOf("remove_pred:")===0){
var pi=parseInt(intent.slice(12),10);
if(!(pi>=0&&pi<=7))return false;
var pel=doc.getElementById("pred-"+String(pi+1));
return !!(pel&&String(pel.value||"").trim()!=="");
}
return false;
}

function findHistBar(el){
while(el&&el!==doc){
if(el.getAttribute&&el.getAttribute("data-bucket-index")!==null)return el;
el=el.parentNode;
}
return null;
}

function triggerHistBucket(bar){
if(!bar||!bar.getAttribute)return false;
var idx=bar.getAttribute("data-bucket-index");
if(!idx||!/^[0-9]+$/.test(idx))return false;
var btn=doc.getElementById("hist-bucket-"+idx);
if(!btn||!btn.click)return false;
clearAutoSearch();
btn.click();
return true;
}

function bump(){
gen=Math.min(gen+1,1000000000);
seq=Math.min(seq+1,1000000000);
var genInput=doc.querySelector('input[name="generation"]');
var seqInput=doc.querySelector('input[name="sequence"]');
if(genInput)genInput.value=String(gen);
if(seqInput)seqInput.value=String(seq);
}

var guidance=Object.create(null);
guidance["422"]="Query too broad. Narrow the time window, then run Search.";
guidance["410"]="Results expired. Rerun query.";
guidance["504"]="Query timed out. Narrow the time window, then run Search.";
guidance["503"]="Service busy. Wait, then run Search again.";
var notices=Object.create(null);
notices["invalid_query"]="Query is invalid";
notices["unsupported_path"]="Attribute path not supported";
notices["row_expired"]="Row expired. Rerun query. This row is past the retention window.";
notices["not_found"]="Event not found";
var statusOwnsFocus=false;

function statusEl(){return doc.getElementById("status");}
function resultsEl(){return doc.getElementById("results-region");}
function focusStatus(st){
statusOwnsFocus=true;
st.focus();
}

function clearNamed(form,name){
var one=form.querySelector('input[name="'+name+'"]');
if(!one)one=form.querySelector('[name="'+name+'"]');
if(one)one.value="";
if(form.querySelectorAll){
var all=form.querySelectorAll('[name="'+name+'"]');
for(var i=0;i<all.length;i++)all[i].value="";
}
}

function clearFormFields(f){
if(!f)return;
clearNamed(f,"csrf");
clearNamed(f,"source");
clearNamed(f,"from");
clearNamed(f,"to");
clearNamed(f,"severity");
clearNamed(f,"exact_severity");
clearNamed(f,"trace_id");
clearNamed(f,"q");
clearNamed(f,"q_hash");
clearNamed(f,"term");
clearNamed(f,"exclude_term");
clearNamed(f,"path");
clearNamed(f,"pval");
clearNamed(f,"view");
clearNamed(f,"cursor");
if(f.querySelectorAll){
var lf=f.querySelectorAll(".live-filter");
for(var j=lf.length-1;j>=0;j--){
lf[j].value="";
if(lf[j].remove)lf[j].remove();
}
}
}

function clearProtected(){
lastRowBtn=null;
var region=resultsEl();
if(region)region.innerHTML="";
var d=doc.getElementById("detail-region");
if(d)d.innerHTML="";
var st=statusEl();
if(st)st.textContent="";
var forms=[];
if(main&&main.querySelectorAll){
var mf=main.querySelectorAll("form");
for(var i=0;i<mf.length;i++)forms.push(mf[i]);
}else if(main&&main.querySelector){
var first=main.querySelector("form");
if(first)forms.push(first);
}
if(doc.querySelectorAll){
var df=doc.querySelectorAll("form");
for(var k=0;k<df.length;k++){
if(forms.indexOf(df[k])===-1)forms.push(df[k]);
}
}
for(var m=0;m<forms.length;m++)clearFormFields(forms[m]);
if(doc.querySelectorAll){
var lf=doc.querySelectorAll(".live-filter");
for(var n=lf.length-1;n>=0;n--){
lf[n].value="";
if(lf[n].remove)lf[n].remove();
}
}
}

function enableButtons(){
var btns=doc.querySelectorAll("button[type=submit]");
for(var i=0;i<btns.length;i++){
btns[i].disabled=false;
btns[i].removeAttribute("aria-busy");
}
}

function showGuide(code){
var st=statusEl();
if(!authed||!st)return;
st.textContent=guidance[code];
var region=resultsEl();
if(code==="410"){
var cursors=doc.querySelectorAll('input[name="cursor"]');
for(var i=0;i<cursors.length;i++)cursors[i].value="";
if(region)region.textContent="";
}
if((code==="504"||code==="422"||code==="503")&&region){
region.setAttribute("data-stale","true");
}
enableButtons();
focusStatus(st);
}

function showNotice(text){
var st=statusEl();
if(!authed||!st)return;
st.textContent=text;
enableButtons();
focusStatus(st);
}

function redirectToLogin(){
if(typeof location==="undefined"||!location)return;
if(typeof location.replace==="function"){
location.replace("/login");
}else{
location.href="/login";
}
}

function onAuthFail(){
if(!authed)return;
authed=false;
clearAutoSearch();
closeTimePicker(false,false);
if(pendingAbort)try{pendingAbort.abort();}catch(e){}
pendingAbort=null;
clearLive();
clearProtected();
var st=statusEl();
if(st){
st.textContent="Session expired. ";
var a=doc.createElement("a");
a.href="/login";
a.textContent="Sign in";
st.appendChild(a);
focusStatus(st);
}
redirectToLogin();
}

function onErr(e){
if(!authed)return;
var xhr=e&&e.detail&&e.detail.xhr;
var meta=xhr?reqMeta.get(xhr):null;
if(!meta||meta.gen!==gen||meta.seq!==seq){return;}
if(pendingAbort===xhr){try{pendingAbort.abort();}catch(err){}pendingAbort=null;}
var st=statusEl();
if(st){st.textContent="Request failed. Retry manually.";focusStatus(st);}
var btns=doc.querySelectorAll("button[type=submit]");
for(var i=0;i<btns.length;i++){
btns[i].disabled=false;
btns[i].removeAttribute("aria-busy");
}
}

htmx.on("htmx:configRequest",function(e){
var path=(e.detail&&e.detail.path)||"";
if(isLivePath(path)){
if(!authed){e.preventDefault();return;}
var intent=(e.detail.parameters&&e.detail.parameters.intent)||"poll";
if(intent!=="start"&&!liveRun){e.preventDefault();return;}
if(liveXhrOpen()){e.preventDefault();return;}
if(e.detail.parameters)e.detail.parameters.live_gen=String(liveGen);
return;
}
if(!authed){e.preventDefault();return;}
bump();
e.detail.parameters.generation=String(gen);
e.detail.parameters.sequence=String(seq);
if(autoSearchNext){
e.detail.parameters.intent="auto_search";
}
});

htmx.on("htmx:beforeRequest",function(e){
var d=e.detail;
var kind="results";
var sel="";
var origin="";
var path=d.requestConfig.path||"";
if(isLivePath(path)){
var intent=(d.requestConfig.parameters&&d.requestConfig.parameters.intent)||"";
if(intent!=="start"&&!liveRun){e.preventDefault();return;}
if(liveXhrOpen()){e.preventDefault();return;}
d.xhr.__epoch=liveEpoch;
liveXhr=d.xhr;
liveXhrs.add(d.xhr);
return;
}
var fIntent=(d.requestConfig.parameters&&d.requestConfig.parameters.intent)||"";
var isFilterEdit=fIntent==="add_term"||fIntent==="add_exclude_term"||fIntent==="add_pred"||fIntent.indexOf("remove_term:")===0||fIntent.indexOf("remove_exclude_term:")===0||fIntent.indexOf("remove_pred:")===0;
if(isFilterEdit){
clearAutoSearch();
var searchAfter=filterRemovalHadValue(fIntent);
kind="filters-form";
reqMeta.set(d.xhr,{kind:kind,sel:"",origin:"",gen:gen,seq:seq,searchAfter:searchAfter});
return;
}
clearAutoSearch();
if(path.indexOf("/search")!==-1){
lastSearchSnap=filterSnapshot();
pauseLiveForSearch();
}
var st=statusEl();
if(path.indexOf("/search")!==-1&&st&&authed){
st.textContent="Searching...";
}
var region=resultsEl();
if(region&&path.indexOf("/search")!==-1){
region.setAttribute("data-stale","true");
}
if(path.indexOf("/detail")!==-1){
kind="detail";
if(d.requestConfig.parameters.id){
sel=d.requestConfig.parameters.id;
origin=sel;
}
}else if(path.indexOf("/context")!==-1){
kind="surrounding";
if(d.requestConfig.parameters.id){
sel=d.requestConfig.parameters.id;
origin=sel;
}
}else{
if(d.requestConfig.parameters.origin)origin=d.requestConfig.parameters.origin;
}
reqMeta.set(d.xhr,{kind:kind,sel:sel,origin:origin,gen:gen,seq:seq,auto:fIntent==="auto_search"});
if(pendingAbort)try{pendingAbort.abort();}catch(err){}
pendingAbort=d.xhr;
});

htmx.on("htmx:beforeOnLoad",function(e){
var xhr=e&&e.detail&&e.detail.xhr;
if(xhr&&(xhr.status===401||xhr.status===403)){
onAuthFail();
if(e.preventDefault)e.preventDefault();
}
});

htmx.on("htmx:beforeSwap",function(e){
var d=e.detail;
var xhr=d.xhr;
if(xhr&&liveXhrs.has(xhr)){
if(!authed||xhr.status<200||xhr.status>=300){e.preventDefault();return;}
var liveCT=xhr.getResponseHeader("Content-Type")||"";
if(liveCT.indexOf("text/html")===-1){e.preventDefault();return;}
if(liveHeader(xhr,"X-Live-Gen")!==String(liveGen)){e.preventDefault();return;}
try{
var liveURL=new URL(xhr.responseURL);
if(liveURL.origin!==location.origin){e.preventDefault();return;}
}catch(liveErr){e.preventDefault();return;}
return;
}
if(!authed){e.preventDefault();return;}
if(xhr.status<200||xhr.status>=300){e.preventDefault();return;}
var ct=xhr.getResponseHeader("Content-Type")||"";
if(ct.indexOf("text/html")===-1){e.preventDefault();return;}
var meta=reqMeta.get(xhr);
if(!meta){e.preventDefault();return;}
var fg=xhr.getResponseHeader("X-Generation");
var fs=xhr.getResponseHeader("X-Sequence");
var fk=xhr.getResponseHeader("X-Fragment-Kind");
var fsel=xhr.getResponseHeader("X-Selection");
var fo=xhr.getResponseHeader("X-Origin");
if(fk!==meta.kind||fg!==String(meta.gen)||fs!==String(seq)){e.preventDefault();return;}
if(fsel!==meta.sel||fo!==meta.origin){e.preventDefault();return;}
try{
var u=new URL(xhr.responseURL);
if(u.origin!==location.origin){e.preventDefault();return;}
}catch(err){e.preventDefault();return;}
});

htmx.on("htmx:oobBeforeSwap",function(e){
var t=e&&e.detail&&e.detail.target;
if(t&&tpEl&&(t.id==="f-from"||t.id==="f-to")){
e.detail.shouldSwap=false;
return;
}
if(t&&doc.activeElement===t&&(t.id==="f-from"||t.id==="f-to"||t.id==="f-trace-id"||t.id==="f-query-bar")){
e.detail.shouldSwap=false;
return;
}
if(t&&t.id==="f-q-hash"){
var qb=doc.getElementById("f-query-bar");
if(qb&&doc.activeElement===qb)e.detail.shouldSwap=false;
}
});

htmx.on("htmx:afterSwap",function(e){
if(tpEl&&tpEl.isConnected===false){
closeTimePicker(false,false);
}
var d=e.detail;
var liveX=d&&d.xhr;
if(liveX&&liveXhrs.has(liveX)){
if(liveX.__epoch!==liveEpoch){
if(liveXhr===liveX)liveXhr=null;
return;
}
if(liveXhr===liveX)liveXhr=null;
var liveTarget=d.target;
var liveID=liveTarget&&liveTarget.id;
if(liveID==="live-ack")onLiveAck(doc.getElementById("live-ack"));
else onLiveBatch(liveX);
return;
}
if(pendingAbort===d.xhr)pendingAbort=null;
statusOwnsFocus=false;
var swapMeta=reqMeta.get(d.xhr);
var fk=d.xhr.getResponseHeader("X-Fragment-Kind");
if(fk==="filters-form"){
var fTarget=doc.getElementById("msg-term-1")||doc.getElementById("source-select");
if(fTarget&&fTarget.focus)fTarget.focus();
if(swapMeta&&swapMeta.searchAfter){
pendingFilterSearch=true;
}
return;
}
pendingAbort=null;
var region=resultsEl();
var dr=doc.getElementById("detail-region");
if(fk==="detail"){
if(region){region.hidden=true;region.setAttribute("inert","");}
pauseLiveForDetail();
var h=doc.getElementById("detail-heading");
if(h)h.focus();
}else if(fk==="surrounding"){
var sh=doc.getElementById("surrounding-heading");
if(sh)sh.focus();
}else{
if(dr)dr.innerHTML="";
if(region){region.hidden=false;region.removeAttribute("inert");}
lastSearchSnap=filterSnapshot();
onSearchResultsSwapped();
var origin=d.xhr.getResponseHeader("X-Origin");
var btn=null;
if(origin){
btn=doc.getElementById("event-"+origin+"-open")||doc.getElementById("live-event-"+origin+"-open");
}
if(btn){btn.focus();}
else if(!swapMeta||!swapMeta.auto){
var rh=doc.getElementById("results-heading");
if(rh)rh.focus();
}
}
});

htmx.on("htmx:afterRequest",function(e){
var d=e.detail;
var xhr=d.xhr;
if(xhr.status===401||xhr.status===403){onAuthFail();return;}
if(liveXhrs.has(xhr)){
if(xhr.__epoch!==liveEpoch){
if(liveXhr===xhr)liveXhr=null;
return;
}
if(liveXhr===xhr)liveXhr=null;
onLiveHTTP(xhr);
return;
}
if(xhr.status<400)return;
var meta=reqMeta.get(xhr);
if(!meta||meta.gen!==gen||meta.seq!==seq)return;
onSearchFailed();
var code=String(xhr.status);
if(guidance[code]){showGuide(code);return;}
var notice="";
try{notice=xhr.getResponseHeader("X-Notice")||"";}catch(err){notice="";}
if(notices[notice]){showNotice(notices[notice]);return;}
onErr(e);
});

htmx.on("htmx:sendError",function(e){
if(liveTransport(e))return;
onSearchFailed();
onErr(e);
});
htmx.on("htmx:timeout",function(e){
if(liveTransport(e))return;
if(!authed)return;
var xhr=e&&e.detail&&e.detail.xhr;
var meta=xhr?reqMeta.get(xhr):null;
if(!meta||meta.gen!==gen||meta.seq!==seq)return;
if(pendingAbort===xhr){try{pendingAbort.abort();}catch(err){}pendingAbort=null;}
onSearchFailed();
showGuide("504");
});

doc.addEventListener("click",function(e){
var t=e.target;
if(!t)return;
var pickBtn=findTimePickBtn(t);
if(pickBtn){
if(e.preventDefault)e.preventDefault();
openTimePicker(pickBtn,pickBtn.getAttribute("data-time-picker")||"");
return;
}
if(tpEl){
if(inTimePicker(t)){
handleTimePickerClick(t,e);
return;
}
closeTimePicker(false,!isInteractiveTarget(t));
}
var histBar=findHistBar(t);
if(histBar){
if(triggerHistBucket(histBar)&&e.preventDefault)e.preventDefault();
return;
}
if(!t.id)return;
if(t.id==="btn-live-pause"){pauseLive();return;}
if(t.id==="btn-live-resume"||t.id==="btn-live-reconnect"){resumeLive(t);return;}
if(t.id==="btn-search-gap"){searchGap(e);return;}
if(t.id==="btn-copy-cli"){
var cmd=t.getAttribute?t.getAttribute("data-cli-cmd"):"";
var cliNote=doc.getElementById("status");
function sayCLI(text){
if(!cliNote)return;
cliNote.textContent=text;
focusStatus(cliNote);
}
if(!cmd||!navigator.clipboard||!navigator.clipboard.writeText){
sayCLI("Copy unavailable; open CLI command below");
return;
}
navigator.clipboard.writeText(cmd).then(function(){
sayCLI("CLI command copied");
},function(){
sayCLI("Copy unavailable; open CLI command below");
});
return;
}
if(t.id!=="btn-copy")return;
var pre=doc.getElementById("redacted-json");
var note=doc.getElementById("status");
function say(text){
if(!note)return;
note.textContent=text;
focusStatus(note);
}
if(!pre||!navigator.clipboard||!navigator.clipboard.writeText){
say("Copy unavailable; select JSON below");
return;
}
navigator.clipboard.writeText(pre.textContent).then(function(){
say("JSON copied");
},function(){
say("Copy unavailable; select JSON below");
});
});

window.addEventListener("pagehide",function(){
clearAutoSearch();
closeTimePicker(false,false);
liveStop();
clearLive();
clearProtected();
if(pendingAbort)try{pendingAbort.abort();}catch(e){}
pendingAbort=null;
});

window.addEventListener("pageshow",function(e){
if(e.persisted){
window.location.reload();
}
});

doc.addEventListener("submit",function(e){
if(e.target&&e.target.getAttribute&&e.target.getAttribute("data-no-disable")==="true")return;
var btn=e.submitter;
if(!btn||btn.tagName!=="BUTTON")return;
setTimeout(function(){
if(!btn.isConnected)return;
btn.disabled=true;
btn.setAttribute("aria-busy","true");
},0);
},true);

doc.addEventListener("reset",function(e){
var f=e.target;
if(!f||f.tagName!=="FORM"||!f.querySelectorAll)return;
var btns=f.querySelectorAll("button[type=submit]");
for(var i=0;i<btns.length;i++){
btns[i].disabled=false;
btns[i].removeAttribute("aria-busy");
}
});

htmx.on("htmx:afterSettle",function(){
var btns=doc.querySelectorAll("button[type=submit]");
for(var i=0;i<btns.length;i++){
btns[i].disabled=false;
btns[i].removeAttribute("aria-busy");
}
if(pendingFilterSearch){
pendingFilterSearch=false;
triggerAutoSearch();
return;
}
if(!statusOwnsFocus)return;
var st=statusEl();
if(st)st.focus();
});

var liveRun=false;
var liveWant=false;
var liveStarted=false;
var livePausedBySearch=false;
var liveHold="";
var liveStatusText="Live is off.";
var liveStatusState="off";
var liveMs=1000;
var liveGen=1;
var liveIntentOnce="";
var liveXhr=null;
var liveXhrs=new WeakSet();
var liveEpoch=0;
var liveGapFrom="";
var liveGapTo="";
var liveRetryTimer=0;

function isLivePath(path){return !!path&&path.indexOf("/investigate/live")!==-1;}
function liveHeader(xhr,name){
if(!xhr||!xhr.getResponseHeader)return "";
try{return xhr.getResponseHeader(name)||"";}catch(err){return "";}
}
function setLiveStatus(text,state){
liveStatusText=text;
if(state)liveStatusState=state;
var st=doc.getElementById("live-status");
if(!st)return;
st.textContent=text;
if(state)st.setAttribute("data-state",state);
}
function showEl(id,on){
var el=doc.getElementById(id);
if(!el)return;
el.hidden=!on;
}
function syncLiveButtons(){
var resumable=liveHold==="user"||liveHold==="scroll"||liveHold==="historical";
var bad=liveHold==="error"||liveHold==="gap"||liveHold==="throttled"||liveHold==="invalid";
showEl("btn-live-pause",liveWant&&!liveHold&&!bad);
showEl("btn-live-resume",resumable);
showEl("btn-live-reconnect",liveHold==="error"||liveHold==="throttled");
showEl("btn-search-gap",liveHold==="gap");
}
function syncLiveUI(){
setLiveStatus(liveStatusText,liveStatusState);
syncLiveButtons();
}
function randomClient(){
var hex="";
var cryptoObj=(typeof crypto!=="undefined")?crypto:null;
if(cryptoObj&&cryptoObj.getRandomValues&&typeof Uint8Array==="function"){
var bytes=new Uint8Array(8);
cryptoObj.getRandomValues(bytes);
for(var i=0;i<bytes.length;i++){
var h=bytes[i].toString(16);
if(h.length<2)h="0"+h;
hex+=h;
}
return hex;
}
return "liveclient0000001";
}
// A duplicated tab copies sessionStorage, so both tabs share this client id.
// The server then throttles the second tab.
function initLiveClient(){
var el=doc.getElementById("live-client");
if(!el)return;
var saved="";
try{
if(typeof sessionStorage!=="undefined"&&sessionStorage)saved=sessionStorage.getItem("ledge_live_client")||"";
}catch(err){saved="";}
if(/^[a-z0-9]{8,32}$/.test(saved))el.value=saved;
else if(!el.value)el.value=randomClient();
try{
if(typeof sessionStorage!=="undefined"&&sessionStorage&&el.value)sessionStorage.setItem("ledge_live_client",el.value);
}catch(err){}
}
function applyAsOf(v){
if(v===null||v===undefined||v==="")return;
var el=doc.getElementById("live-as-of");
if(el)el.value=String(v);
}
function kickLive(){
if(!liveWant||liveHold||liveXhrOpen())return;
var el=doc.getElementById("live-trigger");
if(!el||typeof htmx==="undefined"||!htmx.trigger)return;
htmx.trigger(el,"live-now");
}
function liveStop(){
var client=doc.getElementById("live-client");
var csrf=doc.querySelector('#live-form input[name="csrf"]');
if(!client||!client.value||!csrf||!csrf.value)return;
var body="csrf="+encodeURIComponent(csrf.value)+"&intent=stop&client="+encodeURIComponent(client.value)+"&live_gen=1&cursor_received=0&cursor_id=0&severity=1";
try{
if(typeof fetch==="function"){
fetch("/investigate/live",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:body,keepalive:true,credentials:"same-origin"});
}
}catch(err){}
}
function liveRowsEl(){return doc.getElementById("results-rows");}
function scrollHeld(){
var rows=liveRowsEl();
return !!(rows&&rows.scrollTop>1);
}
function hiddenHeld(){return doc.visibilityState==="hidden";}
function detailHeld(){
var dr=doc.getElementById("detail-region");
if(!dr)return false;
return !!(dr.innerHTML&&String(dr.innerHTML).trim())||!!(dr.children&&dr.children.length>0);
}
function isMainLiveEligible(){
var presetEl=doc.getElementById("time-select");
var pv=presetEl?String(presetEl.value||""):"";
if(pv==="custom")return false;
var region=resultsEl();
if(region&&region.getAttribute){
if(region.getAttribute("data-paged")==="1")return false;
if(region.getAttribute("data-live-eligible")==="0"&&pv==="")return false;
}
return true;
}
function applyRegionCursor(){
var region=resultsEl();
if(!region||!region.getAttribute)return false;
var recv=region.getAttribute("data-live-received")||"";
var id=region.getAttribute("data-live-id")||"";
var asOf=region.getAttribute("data-live-as-of")||"";
if(recv&&id){
applyCursor(recv,id);
if(asOf)applyAsOf(asOf);
return true;
}
return false;
}
function unmountStartTrigger(){
var el=doc.getElementById("live-start-trigger");
if(el){
if(typeof htmx!=="undefined"&&htmx.remove)htmx.remove(el);
else if(el.remove)el.remove();
}
}
function unmountTrigger(){
liveEpoch++;
liveRun=false;
unmountStartTrigger();
var el=doc.getElementById("live-trigger");
if(el){
if(typeof htmx!=="undefined"&&htmx.remove)htmx.remove(el);
else if(el.remove)el.remove();
}
if(liveXhr){
var xhr=liveXhr;
liveXhr=null;
try{xhr.abort();}catch(err){}
}
}
function mountTrigger(){
if(!liveWant||liveHold)return;
var host=doc.getElementById("live-transport");
if(!host)return;
var every=String(liveMs);
var old=doc.getElementById("live-trigger");
if(old&&old.getAttribute("data-every")===every){liveRun=true;return;}
if(old){
if(htmx.remove)htmx.remove(old);
else if(old.remove)old.remove();
}
var el=doc.createElement("div");
el.id="live-trigger";
el.setAttribute("hx-post","/investigate/live");
el.setAttribute("hx-trigger","every "+every+"ms, live-now");
el.setAttribute("data-every",every);
el.setAttribute("hx-target","#live-incoming");
el.setAttribute("hx-swap","innerHTML");
el.setAttribute("hx-sync","#live-trigger:drop");
el.setAttribute("hx-include","#live-form");
var intent=liveIntentOnce||"poll";
liveIntentOnce="";
el.setAttribute("hx-vals","{\"intent\":\""+intent+"\"}");
el.hidden=true;
host.appendChild(el);
liveRun=true;
if(htmx.process)htmx.process(el);
}
function startLive(useRegionCursor){
if(!authed)return;
var host=doc.getElementById("live-transport");
var form=doc.getElementById("live-form");
if(!host||!form)return;
freezeLiveFilters();
bumpLiveGen();
if(useRegionCursor){
if(!applyRegionCursor()){
applyCursor("0","0");
applyAsOf("0");
}
}else{
applyCursor("0","0");
applyAsOf("0");
}
unmountTrigger();
liveWant=true;
liveRun=true;
liveHold="";
liveMs=1000;
setLiveStatus("Live: Receiving","receiving");
syncLiveButtons();
var el=doc.createElement("div");
el.id="live-start-trigger";
el.setAttribute("hx-post","/investigate/live");
el.setAttribute("hx-trigger","live-start-now");
el.setAttribute("hx-target","#live-ack");
el.setAttribute("hx-swap","outerHTML");
el.setAttribute("hx-sync","#live-start-trigger:drop");
el.setAttribute("hx-include","#live-form");
el.setAttribute("hx-vals",'{"intent":"start"}');
el.hidden=true;
host.appendChild(el);
if(typeof htmx!=="undefined"){
if(htmx.process)htmx.process(el);
if(htmx.trigger)htmx.trigger(el,"live-start-now");
}
}
function pauseLiveForSearch(){
var form=doc.getElementById("live-form");
if(!form)return;
if(liveWant&&liveHold!=="user"){
livePausedBySearch=true;
}
bumpLiveGen();
unmountTrigger();
}
function onSearchFailed(){
if(!livePausedBySearch)return;
livePausedBySearch=false;
if(liveHold==="user")return;
liveWant=false;
liveHold="historical";
setLiveStatus("Live: Paused","paused");
syncLiveButtons();
}
function onSearchResultsSwapped(){
livePausedBySearch=false;
var form=doc.getElementById("live-form");
if(!form||!authed)return;
freezeLiveFilters();
if(!isMainLiveEligible()){
liveWant=false;
liveHold="historical";
unmountTrigger();
setLiveStatus("Live: Paused (historical)","paused");
syncLiveButtons();
return;
}
if(liveHold==="user"){
applyRegionCursor();
syncLiveUI();
return;
}
applyRegionCursor();
bumpLiveGen();
if(!liveStarted){
startLive(true);
return;
}
liveWant=true;
liveHold="";
if(hiddenHeld())liveHold="hidden";
else if(detailHeld())liveHold="detail";
else if(scrollHeld())liveHold="scroll";
liveMs=1000;
if(liveHold){
setLiveStatus("Live: Paused","paused");
syncLiveButtons();
}else{
setLiveStatus("Live: Receiving","receiving");
syncLiveButtons();
mountTrigger();
}
}
function pauseLiveForDetail(){
if(!liveWant||liveHold)return;
liveHold="detail";
unmountTrigger();
setLiveStatus("Live: Paused","paused");
syncLiveButtons();
}
function resumeLiveFromDetail(){
if(liveHold!=="detail")return;
if(!isMainLiveEligible()){
liveWant=false;
liveHold="historical";
setLiveStatus("Live: Paused (historical)","paused");
syncLiveButtons();
return;
}
if(!liveStarted){
liveHold="";
startLive(true);
return;
}
if(!liveWant)return;
if(hiddenHeld()){liveHold="hidden";return;}
if(scrollHeld()){liveHold="scroll";syncLiveButtons();return;}
liveHold="";
liveIntentOnce="resume";
liveMs=1000;
setLiveStatus("Live: Receiving","receiving");
syncLiveButtons();
mountTrigger();
}
function freezeLiveFilters(){
var form=doc.getElementById("live-form");
var filters=doc.getElementById("filters");
if(!form||!filters||!form.querySelectorAll)return;
var old=form.querySelectorAll(".live-filter");
for(var i=old.length-1;i>=0;i--){if(old[i].remove)old[i].remove();}
function add(name,value){
var input=doc.createElement("input");
input.type="hidden";
input.name=name;
input.value=value;
input.className="live-filter";
form.appendChild(input);
}
var sel=doc.getElementById("source-select");
if(sel&&sel.options){
for(var s=0;s<sel.options.length;s++){
if(sel.options[s].selected)add("source",sel.options[s].value);
}
}
var sev=doc.getElementById("severity-select");
var sevInput=doc.getElementById("live-severity");
if(sev&&sevInput)sevInput.value=sev.value||"1";
var exSevs=filters.querySelectorAll("input[name=exact_severity]");
for(var es=0;es<exSevs.length;es++){if(exSevs[es].value)add("exact_severity",exSevs[es].value);}
var qb=doc.getElementById("f-query-bar")||filters.querySelector("input[name=q]");
var qh=filters.querySelector("input[name=q_hash]");
if(qb&&qb.value)add("q",qb.value);
if(qh&&qh.value)add("q_hash",qh.value);
var trace=doc.getElementById("f-trace-id")||filters.querySelector("input[name=trace_id]");
if(trace&&trace.value)add("trace_id",trace.value);
var terms=filters.querySelectorAll("input[name=term]");
for(var t=0;t<terms.length;t++){if(terms[t].value)add("term",terms[t].value);}
var exTerms=filters.querySelectorAll("input[name=exclude_term]");
for(var et=0;et<exTerms.length;et++){if(exTerms[et].value)add("exclude_term",exTerms[et].value);}
var paths=filters.querySelectorAll("input[name=path]");
var ops=filters.querySelectorAll("select[name=op]");
var types=filters.querySelectorAll("select[name=ptype]");
var vals=filters.querySelectorAll("input[name=pval]");
for(var p=0;p<paths.length;p++){
if(!paths[p].value)continue;
add("path",paths[p].value);
add("op",ops[p]?ops[p].value:"eq");
add("ptype",types[p]?types[p].value:"string");
add("pval",vals[p]?vals[p].value:"");
}
}
function bumpLiveGen(){
liveGen=Math.min(liveGen+1,1000000000);
var g=doc.getElementById("live-gen");
if(g)g.value=String(liveGen);
}
function applyCursor(recv,id){
if(recv===null||recv===undefined||recv==="")return;
var a=doc.getElementById("live-cursor-received");
var b=doc.getElementById("live-cursor-id");
if(a)a.value=String(recv);
if(b&&id!==null&&id!==undefined&&id!=="")b.value=String(id);
}
function mergeLive(root){
var list=liveRowsEl();
if(!list||!root||!root.querySelectorAll)return 0;
var items=root.querySelectorAll("li");
var added=0;
for(var i=0;i<items.length;i++){
var id=items[i].getAttribute("data-ingest-id");
if(!id||!/^[0-9]+$/.test(id))continue;
if(list.querySelector('li[data-ingest-id="'+id+'"]'))continue;
if(list.insertBefore)list.insertBefore(items[i],list.firstChild);
else list.appendChild(items[i]);
if(typeof htmx!=="undefined"&&htmx.process)htmx.process(items[i]);
added++;
}
while(list.children&&list.children.length>1000)list.removeChild(list.lastChild);
if(added>0){
list.hidden=false;
var head=doc.getElementById("results-table-head");
if(head)head.hidden=false;
var foot=doc.getElementById("results-footer");
if(foot)foot.hidden=false;
var empty=doc.getElementById("results-empty");
if(empty)empty.hidden=true;
var countEl=doc.getElementById("results-count");
if(countEl&&list.children){
countEl.textContent="Showing "+String(list.children.length)+" · newest first";
countEl.hidden=false;
}
}
return added;
}
function clearLive(){
liveWant=false;
liveStarted=false;
livePausedBySearch=false;
liveHold="";
unmountTrigger();
var rows=liveRowsEl();
if(rows){
if(rows.textContent!==undefined)rows.textContent="";
rows.innerHTML="";
}
setLiveStatus("","off");
syncLiveButtons();
}
function stopLiveTerminal(hold,text,state){
liveWant=false;
liveHold=hold;
unmountTrigger();
setLiveStatus(text,state);
syncLiveButtons();
}
function onLiveHTTP(xhr){
if(!xhr)return;
var status=xhr.status;
if(status>=200&&status<300)return;
if(status===410){
liveGapFrom=liveHeader(xhr,"X-Live-Gap-From");
liveGapTo=liveHeader(xhr,"X-Live-Gap-To");
stopLiveTerminal("gap","Live: Gap detected","gap");
return;
}
if(status===429||status===503){
liveWant=false;
liveHold="throttled";
unmountTrigger();
setLiveStatus("Live: Throttled","throttled");
syncLiveButtons();
var btn=doc.getElementById("btn-live-reconnect");
var sec=parseInt(liveHeader(xhr,"Retry-After"),10);
if(!(sec>=0&&sec<=86400))sec=5;
if(btn){
btn.disabled=true;
if(liveRetryTimer)clearTimeout(liveRetryTimer);
liveRetryTimer=setTimeout(function(){
var b=doc.getElementById("btn-live-reconnect");
if(b)b.disabled=false;
},sec*1000);
}
return;
}
if(status===400||status===422){
stopLiveTerminal("invalid","Live: Query invalid","invalid");
var src=doc.getElementById("source-select");
if(src&&src.focus)src.focus();
return;
}
if(status===504||status>=500){
stopLiveTerminal("error","Live: Disconnected","disconnected");
return;
}
stopLiveTerminal("error","Live: Error","error");
}
function onLiveAck(ack){
unmountStartTrigger();
if(!ack)return;
liveStarted=true;
applyCursor(ack.getAttribute("data-cursor-received"),ack.getAttribute("data-cursor-id"));
applyAsOf(ack.getAttribute("data-as-of"));
if(!isMainLiveEligible()){
liveWant=false;
liveHold="historical";
setLiveStatus("Live: Paused (historical)","paused");
syncLiveButtons();
return;
}
setLiveStatus(ack.textContent||"Live: Receiving",ack.getAttribute("data-state")||"receiving");
liveWant=true;
liveHold="";
if(hiddenHeld())liveHold="hidden";
else if(detailHeld())liveHold="detail";
else if(scrollHeld())liveHold="scroll";
if(liveHold)setLiveStatus("Live: Paused","paused");
liveMs=1000;
syncLiveButtons();
mountTrigger();
}
function onLiveBatch(xhr){
var incoming=doc.getElementById("live-incoming");
var root=incoming;
if(incoming&&incoming.querySelector){
var batch=incoming.querySelector("#live-batch");
if(batch)root=batch;
}
var added=mergeLive(root);
var recv=liveHeader(xhr,"X-Live-Cursor-Received");
var id=liveHeader(xhr,"X-Live-Cursor-Id");
if(!recv&&root&&root.getAttribute){
recv=root.getAttribute("data-cursor-received")||"";
id=root.getAttribute("data-cursor-id")||"";
}
applyCursor(recv,id);
var asOf=liveHeader(xhr,"X-Live-As-Of");
if(!asOf&&root&&root.getAttribute)asOf=root.getAttribute("data-as-of")||"";
applyAsOf(asOf);
var idle=liveHeader(xhr,"X-Live-Idle")==="1";
if(!liveHeader(xhr,"X-Live-Idle")&&root&&root.getAttribute)idle=root.getAttribute("data-idle")==="1";
var caughtHdr=liveHeader(xhr,"X-Live-Caught");
if(!caughtHdr&&root&&root.getAttribute)caughtHdr=root.getAttribute("data-caught")||"";
var caught=caughtHdr==="1"||(caughtHdr===""&&idle);
if(incoming)incoming.innerHTML="";
if(liveWant&&!liveHold){
if(!caught){
liveMs=1000;
mountTrigger();
kickLive();
}else{
if(added>0)liveMs=1000;
else if(idle)liveMs=Math.min(liveMs*2,2000);
mountTrigger();
}
}
}
function liveXhrOpen(){
if(!liveXhr)return false;
if(liveXhr.__epoch!==liveEpoch||liveXhr.readyState===4){
liveXhr=null;
return false;
}
return true;
}
function liveTransport(e){
var xhr=e&&e.detail&&e.detail.xhr;
if(!xhr||!liveXhrs.has(xhr))return false;
if(xhr.__epoch!==liveEpoch){
if(liveXhr===xhr)liveXhr=null;
return true;
}
if(liveXhr===xhr)liveXhr=null;
if(!liveWant||liveHold)return true;
stopLiveTerminal("error","Live: Disconnected","disconnected");
return true;
}
function pauseLive(){
if(!liveWant)return;
liveHold="user";
setLiveStatus("Live: Paused","paused");
unmountTrigger();
syncLiveButtons();
}
function resumeLive(t){
if(t&&t.disabled)return;
if(liveHold==="historical"||!isMainLiveEligible()){
var presetEl=doc.getElementById("time-select");
if(presetEl&&presetEl.value==="custom")presetEl.value="15m";
liveHold="";
liveWant=true;
clearAutoSearch();
var btn=doc.getElementById("btn-search-implicit")||doc.getElementById("btn-search");
if(btn&&btn.click){
btn.disabled=false;
btn.click();
return;
}
startLive(false);
return;
}
if(liveHold==="scroll"){
var rows=liveRowsEl();
if(rows)rows.scrollTop=0;
}
if(!liveStarted){
startLive(false);
return;
}
liveWant=true;
liveHold="";
unmountTrigger();
liveIntentOnce="resume";
liveMs=1000;
bumpLiveGen();
setLiveStatus("Live: Receiving","receiving");
syncLiveButtons();
mountTrigger();
var pause=doc.getElementById("btn-live-pause");
if(pause&&pause.focus)pause.focus();
}
function searchGap(e){
if(e&&e.preventDefault)e.preventDefault();
var from=doc.getElementById("f-from");
var to=doc.getElementById("f-to");
var preset=doc.getElementById("time-select");
if(from&&liveGapFrom)from.value=liveGapFrom;
if(to&&liveGapTo)to.value=liveGapTo;
if(preset)preset.value="custom";
var src=doc.getElementById("source-select");
if(src&&src.focus)src.focus();
}
function onLiveScroll(){
if(!liveWant||liveHold==="user"||liveHold==="detail"||liveHold==="historical"||liveHold==="gap"||liveHold==="error"||liveHold==="throttled"||liveHold==="invalid")return;
if(scrollHeld()){
if(!liveHold){
liveHold="scroll";
setLiveStatus("Live: Paused","paused");
unmountTrigger();
syncLiveButtons();
}
return;
}
if(liveHold==="scroll"){
liveHold="";
liveIntentOnce="resume";
liveMs=1000;
setLiveStatus("Live: Receiving","receiving");
syncLiveButtons();
mountTrigger();
}
}
doc.addEventListener("visibilitychange",function(){
if(!liveWant||liveHold==="user"||liveHold==="historical"||liveHold==="gap"||liveHold==="error"||liveHold==="throttled"||liveHold==="invalid")return;
if(hiddenHeld()){
liveHold="hidden";
setLiveStatus("Live: Paused","paused");
unmountTrigger();
syncLiveButtons();
return;
}
if(liveHold==="hidden"){
if(detailHeld()){liveHold="detail";return;}
if(scrollHeld()){liveHold="scroll";syncLiveButtons();return;}
liveHold="";
liveIntentOnce="resume";
liveMs=1000;
setLiveStatus("Live: Receiving","receiving");
syncLiveButtons();
mountTrigger();
}
});
doc.addEventListener("scroll",function(e){
var t=e.target;
if(!t||t.id!=="results-rows")return;
onLiveScroll();
},true);
function isEditableTarget(t){
if(!t)return false;
var tag=t.tagName?String(t.tagName).toUpperCase():"";
if(tag==="INPUT"||tag==="TEXTAREA"||tag==="SELECT")return true;
if(t.isContentEditable)return true;
if(t.getAttribute){
var ce=t.getAttribute("contenteditable");
if(ce!==null&&ce!=="false")return true;
}
return false;
}
function rowButtons(){
var region=resultsEl();
if(!region||region.hidden||!region.querySelectorAll)return [];
return region.querySelectorAll('button[id$="-open"]')||[];
}
var TP_MONTHS=["January","February","March","April","May","June","July","August","September","October","November","December"];
var TP_WEEKDAYS=["Su","Mo","Tu","We","Th","Fr","Sa"];
var tpEl=null;
var tpBtn=null;
var tpTargetId="";
var tpDirty=false;
var tpCarryDirty=false;
var tpYear=0;
var tpMonth=0;
var tpDay=1;
var tpHour=0;
var tpMin=0;
var tpSec=0;
var tpViewYear=0;
var tpViewMonth=0;
var tpMonthLabel=null;
var tpDaysGrid=null;
var tpSelectedBtn=null;
var tpHourInput=null;
var tpMinInput=null;
var tpSecInput=null;

function pad2(n){return (n<10?"0":"")+String(n);}
function pad4(n){
var s=String(n);
while(s.length<4)s="0"+s;
return s;
}
function clampInt(raw,min,max,fallback){
var s=String(raw===undefined||raw===null?"":raw).trim();
if(!/^[0-9]+$/.test(s))return fallback;
var n=parseInt(s,10);
if(isNaN(n))return fallback;
if(n<min)return min;
if(n>max)return max;
return n;
}
function parsePickerDate(raw){
var s=String(raw||"").trim();
if(utcTimeRe.test(s)){
var ms=Date.parse(s);
if(!isNaN(ms))return new Date(ms);
}
return new Date();
}
function formatPickerUTC(){
return pad4(tpYear)+"-"+pad2(tpMonth+1)+"-"+pad2(tpDay)+"T"+pad2(tpHour)+":"+pad2(tpMin)+":"+pad2(tpSec)+"Z";
}
function inTimePicker(el){
if(!tpEl)return false;
var cur=el;
while(cur&&cur!==doc){
if(cur===tpEl)return true;
cur=cur.parentNode;
}
return false;
}
function findTimePickBtn(el){
var cur=el;
while(cur&&cur!==doc){
if(cur.getAttribute&&cur.getAttribute("data-time-picker")!==null)return cur;
cur=cur.parentNode;
}
return null;
}
function findTimeField(el){
var cur=el;
while(cur&&cur!==doc){
var cls=cur.className?String(cur.className):"";
if(cls.indexOf("time-field")!==-1)return cur;
cur=cur.parentNode;
}
return el&&el.parentNode?el.parentNode:null;
}
function findPickerControl(el){
var cur=el;
while(cur&&cur!==doc&&cur!==tpEl){
if(cur.getAttribute&&(cur.getAttribute("data-tp-day")!==null||cur.getAttribute("data-tp-action")!==null))return cur;
cur=cur.parentNode;
}
return null;
}
function isInteractiveTarget(el){
if(findHistBar(el))return true;
var cur=el;
while(cur&&cur!==doc){
var tag=cur.tagName?String(cur.tagName).toUpperCase():"";
if(tag==="BUTTON"||tag==="A"||tag==="SELECT"||tag==="OPTION"||tag==="SUMMARY"||tag==="INPUT"||tag==="TEXTAREA")return true;
if(cur.getAttribute&&cur.getAttribute("role")==="button")return true;
cur=cur.parentNode;
}
return false;
}
function syncPickerInputs(){
if(tpHourInput)tpHourInput.value=pad2(tpHour);
if(tpMinInput)tpMinInput.value=pad2(tpMin);
if(tpSecInput)tpSecInput.value=pad2(tpSec);
}
function syncPickerToTarget(){
var target=tpTargetId?doc.getElementById(tpTargetId):null;
if(!target)return;
target.value=formatPickerUTC();
var presetEl=doc.getElementById("time-select");
if(presetEl&&presetEl.value!=="custom")presetEl.value="custom";
tpDirty=true;
}
function renderPickerDays(){
if(!tpDaysGrid||!tpMonthLabel)return;
tpMonthLabel.textContent=TP_MONTHS[tpViewMonth]+" "+String(tpViewYear);
tpDaysGrid.innerHTML="";
tpSelectedBtn=null;
var firstDow=new Date(Date.UTC(tpViewYear,tpViewMonth,1)).getUTCDay();
var daysInMonth=new Date(Date.UTC(tpViewYear,tpViewMonth+1,0)).getUTCDate();
var now=new Date();
var nowY=now.getUTCFullYear();
var nowM=now.getUTCMonth();
var nowD=now.getUTCDate();
for(var blank=0;blank<firstDow;blank++){
var sp=doc.createElement("span");
sp.className="tp-day-empty";
if(sp.setAttribute)sp.setAttribute("aria-hidden","true");
tpDaysGrid.appendChild(sp);
}
for(var d=1;d<=daysInMonth;d++){
var btn=doc.createElement("button");
btn.type="button";
var cls="tp-day";
var isToday=(tpViewYear===nowY&&tpViewMonth===nowM&&d===nowD);
var isSel=(tpViewYear===tpYear&&tpViewMonth===tpMonth&&d===tpDay);
if(isToday)cls+=" tp-day-today";
if(isSel){
cls+=" tp-day-selected";
tpSelectedBtn=btn;
}
btn.className=cls;
btn.textContent=String(d);
if(btn.setAttribute){
btn.setAttribute("data-tp-day",String(d));
btn.setAttribute("aria-label",pad4(tpViewYear)+"-"+pad2(tpViewMonth+1)+"-"+pad2(d)+" UTC");
btn.setAttribute("aria-pressed",isSel?"true":"false");
}
tpDaysGrid.appendChild(btn);
}
}
function closeTimePicker(restoreFocus,triggerSearch){
var wasDirty=tpDirty||tpCarryDirty;
var btn=tpBtn;
if(tpBtn&&tpBtn.setAttribute)tpBtn.setAttribute("aria-expanded","false");
if(tpEl){
if(tpEl.remove)tpEl.remove();
else if(tpEl.parentNode&&tpEl.parentNode.removeChild)tpEl.parentNode.removeChild(tpEl);
}
tpEl=null;
tpBtn=null;
tpTargetId="";
tpDirty=false;
tpCarryDirty=false;
tpMonthLabel=null;
tpDaysGrid=null;
tpSelectedBtn=null;
tpHourInput=null;
tpMinInput=null;
tpSecInput=null;
if(restoreFocus&&btn&&btn.focus)btn.focus();
if(triggerSearch&&wasDirty&&filterSnapshot()!==lastSearchSnap){
clearAutoSearch();
triggerAutoSearch();
}
}
function makePickerTimeInput(unit,max,label){
var inp=doc.createElement("input");
inp.type="number";
inp.className="tp-time-input";
if(inp.setAttribute){
inp.setAttribute("min","0");
inp.setAttribute("max",String(max));
inp.setAttribute("step","1");
inp.setAttribute("inputmode","numeric");
inp.setAttribute("data-tp-unit",unit);
inp.setAttribute("aria-label",label);
}
return inp;
}
function openTimePicker(btn,targetId){
if(!authed)return;
if(targetId!=="f-from"&&targetId!=="f-to")return;
if(tpEl&&tpTargetId===targetId){
closeTimePicker(true,true);
return;
}
if(tpEl){
var carry=tpCarryDirty||tpDirty;
closeTimePicker(false,false);
tpCarryDirty=carry;
}
var target=doc.getElementById(targetId);
var host=findTimeField(btn);
if(!target||!host||!host.appendChild)return;
var dt=parsePickerDate(target.value);
tpYear=dt.getUTCFullYear();
tpMonth=dt.getUTCMonth();
tpDay=dt.getUTCDate();
tpHour=dt.getUTCHours();
tpMin=dt.getUTCMinutes();
tpSec=dt.getUTCSeconds();
tpViewYear=tpYear;
tpViewMonth=tpMonth;
tpTargetId=targetId;
tpBtn=btn;
tpDirty=false;

var pop=doc.createElement("div");
pop.id="time-picker-popover";
pop.className="time-picker-popover";
if(pop.setAttribute){
pop.setAttribute("role","dialog");
pop.setAttribute("aria-label",(targetId==="f-from"?"From":"To")+" date and time (UTC)");
}

var head=doc.createElement("div");
head.className="tp-head";
var prevBtn=doc.createElement("button");
prevBtn.type="button";
prevBtn.className="btn-secondary tp-nav";
prevBtn.textContent="‹";
if(prevBtn.setAttribute){
prevBtn.setAttribute("data-tp-action","prev");
prevBtn.setAttribute("aria-label","Previous month");
}
tpMonthLabel=doc.createElement("span");
tpMonthLabel.className="tp-month-label";
if(tpMonthLabel.setAttribute)tpMonthLabel.setAttribute("aria-live","polite");
var nextBtn=doc.createElement("button");
nextBtn.type="button";
nextBtn.className="btn-secondary tp-nav";
nextBtn.textContent="›";
if(nextBtn.setAttribute){
nextBtn.setAttribute("data-tp-action","next");
nextBtn.setAttribute("aria-label","Next month");
}
head.appendChild(prevBtn);
head.appendChild(tpMonthLabel);
head.appendChild(nextBtn);
pop.appendChild(head);

var wk=doc.createElement("div");
wk.className="tp-weekdays";
if(wk.setAttribute)wk.setAttribute("aria-hidden","true");
for(var wi=0;wi<TP_WEEKDAYS.length;wi++){
var ws=doc.createElement("span");
ws.textContent=TP_WEEKDAYS[wi];
wk.appendChild(ws);
}
pop.appendChild(wk);

tpDaysGrid=doc.createElement("div");
tpDaysGrid.className="tp-days";
pop.appendChild(tpDaysGrid);

var timeRow=doc.createElement("div");
timeRow.className="tp-time-row";
var tLbl=doc.createElement("span");
tLbl.className="tp-time-label";
tLbl.textContent="UTC";
timeRow.appendChild(tLbl);
var tFields=doc.createElement("div");
tFields.className="tp-time-fields";
tpHourInput=makePickerTimeInput("hour",23,"Hour (UTC)");
tpMinInput=makePickerTimeInput("min",59,"Minute (UTC)");
tpSecInput=makePickerTimeInput("sec",59,"Second (UTC)");
var sep1=doc.createElement("span");
sep1.className="tp-time-sep";
sep1.textContent=":";
var sep2=doc.createElement("span");
sep2.className="tp-time-sep";
sep2.textContent=":";
tFields.appendChild(tpHourInput);
tFields.appendChild(sep1);
tFields.appendChild(tpMinInput);
tFields.appendChild(sep2);
tFields.appendChild(tpSecInput);
timeRow.appendChild(tFields);
pop.appendChild(timeRow);

var actions=doc.createElement("div");
actions.className="tp-actions";
var nowBtn=doc.createElement("button");
nowBtn.type="button";
nowBtn.className="btn-secondary btn-xs";
nowBtn.textContent="Now (UTC)";
if(nowBtn.setAttribute)nowBtn.setAttribute("data-tp-action","now");
var applyBtn=doc.createElement("button");
applyBtn.type="button";
applyBtn.className="btn-primary btn-xs";
applyBtn.textContent="Apply";
if(applyBtn.setAttribute)applyBtn.setAttribute("data-tp-action","apply");
actions.appendChild(nowBtn);
actions.appendChild(applyBtn);
pop.appendChild(actions);

syncPickerInputs();
renderPickerDays();
host.appendChild(pop);
tpEl=pop;
if(btn.setAttribute)btn.setAttribute("aria-expanded","true");
}
function handleTimePickerClick(t,e){
var ctrl=findPickerControl(t);
if(!ctrl)return;
if(e.preventDefault)e.preventDefault();
var dayAttr=ctrl.getAttribute("data-tp-day");
if(dayAttr!==null){
var keepFocus=doc.activeElement===ctrl;
var day=clampInt(dayAttr,1,31,tpDay);
tpYear=tpViewYear;
tpMonth=tpViewMonth;
tpDay=day;
renderPickerDays();
if(keepFocus&&tpSelectedBtn&&tpSelectedBtn.focus)tpSelectedBtn.focus();
syncPickerToTarget();
return;
}
var act=ctrl.getAttribute("data-tp-action");
if(act==="prev"){
tpViewMonth--;
if(tpViewMonth<0){tpViewMonth=11;tpViewYear--;}
renderPickerDays();
return;
}
if(act==="next"){
tpViewMonth++;
if(tpViewMonth>11){tpViewMonth=0;tpViewYear++;}
renderPickerDays();
return;
}
if(act==="now"){
var now=new Date();
tpYear=now.getUTCFullYear();
tpMonth=now.getUTCMonth();
tpDay=now.getUTCDate();
tpHour=now.getUTCHours();
tpMin=now.getUTCMinutes();
tpSec=now.getUTCSeconds();
tpViewYear=tpYear;
tpViewMonth=tpMonth;
syncPickerInputs();
renderPickerDays();
syncPickerToTarget();
return;
}
if(act==="apply"){
syncPickerToTarget();
closeTimePicker(true,true);
}
}
function handleTimePickerUnit(t,normalize){
var unit=t.getAttribute?t.getAttribute("data-tp-unit"):"";
if(!unit)return false;
var raw=String(t.value||"").trim();
if(!normalize&&raw==="")return true;
if(unit==="hour"){
tpHour=clampInt(raw,0,23,tpHour);
if(normalize)t.value=pad2(tpHour);
}else if(unit==="min"){
tpMin=clampInt(raw,0,59,tpMin);
if(normalize)t.value=pad2(tpMin);
}else if(unit==="sec"){
tpSec=clampInt(raw,0,59,tpSec);
if(normalize)t.value=pad2(tpSec);
}else{
return false;
}
syncPickerToTarget();
return true;
}

doc.addEventListener("keydown",function(e){
if(!e||e.ctrlKey||e.metaKey||e.altKey)return;
if(tpEl){
if(e.key==="Escape"){
tpCarryDirty=false;
closeTimePicker(true,false);
if(e.preventDefault)e.preventDefault();
return;
}
if(e.key==="Enter"&&inTimePicker(e.target)&&e.target.getAttribute&&e.target.getAttribute("data-tp-unit")){
handleTimePickerUnit(e.target,true);
syncPickerToTarget();
closeTimePicker(true,true);
if(e.preventDefault)e.preventDefault();
return;
}
if((e.key==="j"||e.key==="k")&&inTimePicker(e.target))return;
}
if(isEditableTarget(e.target))return;
var key=e.key;
if(key==="Enter"||key===" "){
var histBar=findHistBar(e.target);
if(histBar){
if(triggerHistBucket(histBar)&&e.preventDefault)e.preventDefault();
return;
}
}
if(key==="Escape"){
var dr=doc.getElementById("detail-region");
if(!dr)return;
if(!detailHeld())return;
var origin=(dr.getAttribute&&dr.getAttribute("data-origin"))||"";
dr.innerHTML="";
var region=resultsEl();
if(region){
region.hidden=false;
if(region.removeAttribute)region.removeAttribute("inert");
}
resumeLiveFromDetail();
var targetBtn=null;
if(origin)targetBtn=doc.getElementById("event-"+origin+"-open")||doc.getElementById("live-event-"+origin+"-open");
if(!targetBtn&&lastRowBtn&&lastRowBtn.isConnected!==false)targetBtn=lastRowBtn;
if(!targetBtn){
var allBtns=rowButtons();
if(allBtns.length>0)targetBtn=allBtns[0];
}
if(targetBtn&&targetBtn.focus){
targetBtn.disabled=false;
if(targetBtn.removeAttribute)targetBtn.removeAttribute("aria-busy");
lastRowBtn=targetBtn;
targetBtn.focus();
}
if(e.preventDefault)e.preventDefault();
return;
}
if(key!=="j"&&key!=="k")return;
var btns=rowButtons();
if(!btns.length)return;
var active=doc.activeElement;
var idx=-1;
for(var i=0;i<btns.length;i++){
if(btns[i]===active){idx=i;break;}
}
var nextIdx=0;
if(key==="j"){
nextIdx=idx<0?0:Math.min(idx+1,btns.length-1);
}else{
nextIdx=idx<=0?0:idx-1;
}
var btn=btns[nextIdx];
if(btn&&btn.focus){
lastRowBtn=btn;
btn.focus();
if(e.preventDefault)e.preventDefault();
}
});
doc.addEventListener("input",function(e){
var t=e&&e.target;
if(!authed||!t)return;
if(tpEl&&inTimePicker(t)&&handleTimePickerUnit(t,false))return;
if(!inFiltersForm(t))return;
var name=t.name||"";
if(!name||name==="view")return;
if(name==="from"||name==="to"){
var presetEl=doc.getElementById("time-select");
if(presetEl&&presetEl.value!=="custom")presetEl.value="custom";
scheduleAutoSearch(AUTO_SEARCH_DEBOUNCE_MS);
return;
}
if(name==="term"||name==="exclude_term"||name==="trace_id"||name==="path"){
scheduleAutoSearch(AUTO_SEARCH_DEBOUNCE_MS);
return;
}
if(name==="pval"){
if(predRowHasPath(t))scheduleAutoSearch(AUTO_SEARCH_DEBOUNCE_MS);
}
});
doc.addEventListener("change",function(e){
var t=e&&e.target;
if(!authed||!t)return;
if(tpEl&&inTimePicker(t)&&handleTimePickerUnit(t,true))return;
if(!inFiltersForm(t))return;
var name=t.name||"";
if(!name||name==="view")return;
var tag=t.tagName?String(t.tagName).toUpperCase():"";
if(tag==="SELECT"){
if(name==="source"||name==="preset"||name==="severity"){
if(name==="severity"){
var f=doc.getElementById("filters");
if(f&&f.querySelectorAll){
var ex=f.querySelectorAll("input[name=exact_severity]");
for(var ei=ex.length-1;ei>=0;ei--){
ex[ei].value="";
if(ex[ei].remove)ex[ei].remove();
}
}
}
clearAutoSearch();
triggerAutoSearch();
return;
}
if(name==="op"||name==="ptype"){
if(predRowHasPath(t)){
clearAutoSearch();
triggerAutoSearch();
}
return;
}
return;
}
if(name==="from"||name==="to"){
var presetEl=doc.getElementById("time-select");
if(presetEl&&presetEl.value!=="custom")presetEl.value="custom";
}
if(name==="term"||name==="exclude_term"||name==="trace_id"||name==="path"||name==="from"||name==="to"||(name==="pval"&&predRowHasPath(t))){
if(autoSearchTimer||filterSnapshot()!==lastSearchSnap){
clearAutoSearch();
triggerAutoSearch();
}
}
});
function bootLive(){
if(!authed)return;
var form=doc.getElementById("live-form");
var host=doc.getElementById("live-transport");
if(!form||!host)return;
if(detailHeld()){
liveWant=isMainLiveEligible();
liveHold="detail";
setLiveStatus("Live: Paused","paused");
syncLiveButtons();
return;
}
if(!isMainLiveEligible()){
liveHold="historical";
setLiveStatus("Live: Paused (historical)","paused");
syncLiveButtons();
return;
}
startLive(true);
}
function initLive(){
initLiveClient();
if((doc.readyState==="loading"||doc.readyState==="interactive")&&doc.addEventListener){
doc.addEventListener("DOMContentLoaded",function(){
if(typeof setTimeout==="function")setTimeout(bootLive,0);
else bootLive();
});
return;
}
bootLive();
}
initLive();
})();