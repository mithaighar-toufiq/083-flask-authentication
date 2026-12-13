
"use strict";
var USERS_KEY="tousi083users",SESSION_KEY="tousi083session";
function $(id){return document.getElementById(id);}
function esc(s){return String(s).replace(/[&<>"']/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c];});}
function loadUsers(){try{var u=JSON.parse(localStorage.getItem(USERS_KEY)||"{}");return u&&typeof u==="object"?u:{};}catch(e){return{};}}
function saveUsers(u){try{localStorage.setItem(USERS_KEY,JSON.stringify(u));}catch(e){}}
function loadSession(){try{return JSON.parse(localStorage.getItem(SESSION_KEY)||"null");}catch(e){return null;}}
function toHex(buf){return Array.prototype.map.call(new Uint8Array(buf),function(b){return b.toString(16).padStart(2,"0");}).join("");}
function randomHex(bytes){
  var a=new Uint8Array(bytes);crypto.getRandomValues(a);return toHex(a.buffer);
}
function hashPassword(salt,password){
  if(!window.crypto||!crypto.subtle)
    return Promise.reject(new Error("WebCrypto is unavailable here (needs a secure context). Open this file in a modern browser over file:// or https."));
  var data=new TextEncoder().encode(salt+":"+password);
  return crypto.subtle.digest("SHA-256",data).then(toHex);
}
// Constant-time-ish comparison for equal-length hex strings.
function safeEqual(a,b){
  if(a.length!==b.length)return false;
  var diff=0;for(var i=0;i<a.length;i++)diff|=a.charCodeAt(i)^b.charCodeAt(i);
  return diff===0;
}
function showTab(which){
  $("loginForm").classList.toggle("hidden",which!=="login");
  $("registerForm").classList.toggle("hidden",which!=="register");
  $("tabLogin").classList.toggle("on",which==="login");
  $("tabRegister").classList.toggle("on",which==="register");
}
$("tabLogin").onclick=function(){showTab("login");};
$("tabRegister").onclick=function(){showTab("register");};
$("registerForm").addEventListener("submit",function(ev){
  ev.preventDefault();
  var user=$("regUser").value.trim(),p1=$("regPass").value,p2=$("regPass2").value;
  function fail(m){$("regError").textContent=m;}
  if(!/^[A-Za-z0-9_]{3,24}$/.test(user))return fail("Username: 3–24 characters, letters, numbers or underscore.");
  if(p1.length<8||!/[A-Za-z]/.test(p1)||!/[0-9]/.test(p1))return fail("Password needs 8+ characters with at least one letter and one number.");
  if(p1!==p2)return fail("Passwords do not match.");
  var users=loadUsers();
  if(users[user.toLowerCase()])return fail("That username is taken. Try logging in instead.");
  $("regError").textContent="";
  var salt=randomHex(16);
  hashPassword(salt,p1).then(function(hash){
    users[user.toLowerCase()]={username:user,salt:salt,hash:hash,created:new Date().toISOString()};
    saveUsers(users);
    $("regPass").value=$("regPass2").value="";
    $("authMsg").textContent="Account created for "+user+". Now log in.";
    showTab("login");$("loginUser").value=user;render();
  }).catch(function(e){fail(e.message);});
});
$("loginForm").addEventListener("submit",function(ev){
  ev.preventDefault();
  var user=$("loginUser").value.trim(),pass=$("loginPass").value;
  function fail(m){$("loginError").textContent=m;}
  if(!user||!pass)return fail("Enter both username and password.");
  var rec=loadUsers()[user.toLowerCase()];
  // Generic error either way — do not reveal whether the account exists.
  if(!rec)return fail("Invalid username or password.");
  hashPassword(rec.salt,pass).then(function(hash){
    if(!safeEqual(hash,rec.hash))return fail("Invalid username or password.");
    $("loginError").textContent="";$("loginPass").value="";
    var session={username:rec.username,token:randomHex(24),
      expires:Date.now()+1000*60*60*4}; // 4-hour simulated session
    try{localStorage.setItem(SESSION_KEY,JSON.stringify(session));}catch(e){}
    $("authMsg").textContent="Welcome back, "+rec.username+".";
    render();
  }).catch(function(e){fail(e.message);});
});
$("logoutBtn").onclick=function(){
  try{localStorage.removeItem(SESSION_KEY);}catch(e){}
  $("authMsg").textContent="Logged out. Session token destroyed.";
  render();
};
$("deleteBtn").onclick=function(){
  var s=loadSession();if(!s)return;
  var users=loadUsers();delete users[s.username.toLowerCase()];saveUsers(users);
  try{localStorage.removeItem(SESSION_KEY);}catch(e){}
  $("authMsg").textContent="Account deleted from this browser.";
  render();
};
function render(){
  var s=loadSession();
  var valid=s&&s.expires>Date.now()&&loadUsers()[String(s.username).toLowerCase()];
  if(s&&!valid){try{localStorage.removeItem(SESSION_KEY);}catch(e){}s=null;}
  $("dash").classList.toggle("hidden",!valid);
  $("lockedCard").classList.toggle("hidden",!!valid);
  if(valid){
    $("whoami").textContent=s.username;
    $("sessionInfo").textContent="session token: "+s.token.slice(0,16)+"… · expires "+
      new Date(s.expires).toLocaleTimeString("en-IN");
  }
  var users=loadUsers(),names=Object.keys(users);
  $("inspector").innerHTML=names.length?names.map(function(k){var u=users[k];
    return "<p><strong>"+esc(u.username)+"</strong> · created "+esc(u.created.slice(0,10))+
      '</p><p class="mono">salt: '+u.salt+"<br>sha256(salt:password): "+u.hash.slice(0,32)+"…</p>";
  }).join("")+'<p><small>Note: no plaintext password anywhere. Same password on two accounts still gives different hashes because the salts differ.</small></p>'
  :'<p class="empty">No accounts yet in this browser.</p>';
}
render();
