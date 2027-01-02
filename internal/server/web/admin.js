(function(){
"use strict";
function scrubMinted(){
var ids=["minted-token-value","minted-api-token-value"];
for(var k=0;k<ids.length;k++){
var el=document.getElementById(ids[k]);
if(el)el.textContent="";
}
var boxes=["minted-token","minted-api-token"];
for(var b=0;b<boxes.length;b++){
var box=document.getElementById(boxes[b]);
if(box&&box.parentNode)box.parentNode.removeChild(box);
}
if(document.querySelectorAll){
var forms=document.querySelectorAll("form");
for(var i=0;i<forms.length;i++){
if(!forms[i].querySelectorAll)continue;
var csrf=forms[i].querySelectorAll('input[name="csrf"]');
for(var j=0;j<csrf.length;j++)csrf[j].value="";
}
}
}
window.addEventListener("pagehide",scrubMinted);
window.addEventListener("pageshow",function(e){
if(e&&e.persisted){
scrubMinted();
window.location.reload();
}
});

if(!document.querySelectorAll)return;

var copyBtns=document.querySelectorAll("[data-copy-target]");
for(var c=0;c<copyBtns.length;c++){
(function(btn){
if(!btn.addEventListener)return;
btn.addEventListener("click",function(){
var target=document.getElementById(btn.getAttribute("data-copy-target"));
if(!target||!navigator||!navigator.clipboard||!navigator.clipboard.writeText)return;
navigator.clipboard.writeText(target.textContent||"").then(function(){
var prev=btn.textContent;
btn.textContent="Copied";
setTimeout(function(){btn.textContent=prev;},1200);
},function(){});
});
})(copyBtns[c]);
}

var filterBtns=document.querySelectorAll("[data-source-filter]");
var sourceItems=document.querySelectorAll(".source-item[data-source-status]");
if(filterBtns.length&&sourceItems.length){
var applyFilter=function(mode){
for(var i=0;i<filterBtns.length;i++){
var active=filterBtns[i].getAttribute("data-source-filter")===mode;
if(filterBtns[i].classList)filterBtns[i].classList.toggle("seg-active",active);
}
for(var j=0;j<sourceItems.length;j++){
var st=sourceItems[j].getAttribute("data-source-status");
sourceItems[j].hidden=!(mode==="all"||st===mode);
}
};
for(var f=0;f<filterBtns.length;f++){
(function(btn){
if(!btn.addEventListener)return;
btn.addEventListener("click",function(){
applyFilter(btn.getAttribute("data-source-filter"));
});
})(filterBtns[f]);
}
}

var ingestBtns=document.querySelectorAll("[data-ingest-tab]");
var ingestPanels=document.querySelectorAll("[data-ingest-panel]");
if(ingestBtns.length&&ingestPanels.length){
var showIngest=function(mode){
for(var i=0;i<ingestBtns.length;i++){
var on=ingestBtns[i].getAttribute("data-ingest-tab")===mode;
if(ingestBtns[i].classList)ingestBtns[i].classList.toggle("seg-active",on);
}
for(var j=0;j<ingestPanels.length;j++){
ingestPanels[j].hidden=ingestPanels[j].getAttribute("data-ingest-panel")!==mode;
}
};
showIngest("shipper");
for(var t=0;t<ingestBtns.length;t++){
(function(btn){
if(!btn.addEventListener)return;
btn.addEventListener("click",function(){
showIngest(btn.getAttribute("data-ingest-tab"));
});
})(ingestBtns[t]);
}
}

var waitCards=document.querySelectorAll("[data-update-wait]");
var waitCard=waitCards&&waitCards.length?waitCards[0]:null;
if(waitCard&&window.fetch){
var fromVer=waitCard.getAttribute("data-from-version")||"";
var waitMsg=waitCard.querySelector?waitCard.querySelector("[data-update-wait-msg]"):null;
var startedAt=Date.now();
var maxWaitMs=90000;
var pollStatus=function(){
fetch("/admin/updates/status",{credentials:"same-origin",headers:{"Accept":"application/json"}}).then(function(res){
if(!res.ok)throw new Error("status");
return res.json();
}).then(function(data){
if(data&&data.version&&fromVer&&data.version!==fromVer){
window.location.assign("/admin/updates");
return;
}
if(data&&!data.updating&&(data.last_state==="rolled_back"||data.last_state==="failed"||data.last_state==="refused")){
if(waitMsg&&data.last_message){
waitMsg.textContent=data.last_message;
}
window.setTimeout(function(){window.location.assign("/admin/updates");},1200);
return;
}
if(Date.now()-startedAt<maxWaitMs){
window.setTimeout(pollStatus,2000);
}else if(waitMsg){
waitMsg.textContent="Update is taking longer than expected. Use Refresh status or check journalctl -u ledge-update.service.";
}
}).catch(function(){
if(Date.now()-startedAt<maxWaitMs){
window.setTimeout(pollStatus,2000);
}else if(waitMsg){
waitMsg.textContent="Could not reconnect to Ledge yet. Refresh this page once the service restarts.";
}
});
};
window.setTimeout(pollStatus,2000);
}
})();
