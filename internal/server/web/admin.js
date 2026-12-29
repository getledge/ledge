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
})();
