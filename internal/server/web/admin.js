(function(){
"use strict";
function scrubMinted(){
var el=document.getElementById("minted-token-value");
if(el)el.textContent="";
var box=document.getElementById("minted-token");
if(box&&box.parentNode)box.parentNode.removeChild(box);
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
