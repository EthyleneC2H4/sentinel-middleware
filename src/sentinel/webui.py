"""Web UI 最小版（M6.5）：零构建单页控制台。

设计约束：
- 单文件内联 HTML/CSS/JS，无外部资源（CSP 与离线环境均可运行）
- 页面本体匿名可达（无数据）；所有数据端点仍走鉴权链，密钥由使用者
  在页面输入、仅存 localStorage，随 X-API-Key 发往既有 API
- 三组件：实时拦截事件流（轮询 /v1/audit/tail）+ 哈希链区块浏览器视图
  （同一数据源切换渲染）+ 链完整性校验按钮（/v1/audit/verify）
"""
from __future__ import annotations

_PAGE = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sentinel 控制台</title>
<style>
:root{--bg:#0f1420;--panel:#171e2e;--edge:#26314a;--fg:#dce3f2;--dim:#8794ad;
--red:#ff5d5d;--orange:#ffb454;--blue:#5aa9ff;--green:#4cd97b;--mono:ui-monospace,Menlo,monospace}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.5 system-ui,-apple-system,"PingFang SC",sans-serif}
header{display:flex;align-items:center;gap:12px;padding:10px 16px;border-bottom:1px solid var(--edge)}
header h1{font-size:15px;margin:0}
#conn{flex:1;display:flex;gap:8px;justify-content:flex-end}
input[type=password],button{background:var(--panel);border:1px solid var(--edge);color:var(--fg);
border-radius:6px;padding:6px 10px;font-size:13px}
button{cursor:pointer}button:hover{border-color:var(--blue)}button:disabled{opacity:.5;cursor:default}
main{max-width:1080px;margin:0 auto;padding:14px 16px;display:grid;gap:14px}
.bar{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.bar .spacer{flex:1}
.tag{font-size:12px;color:var(--dim)}
#banner{padding:8px 12px;border-radius:8px;display:none;font-family:var(--mono)}
#banner.ok{display:block;background:#12321f;border:1px solid var(--green);color:var(--green)}
#banner.bad{display:block;background:#371a1e;border:1px solid var(--red);color:var(--red)}
.panel{background:var(--panel);border:1px solid var(--edge);border-radius:10px;overflow:hidden}
.panel h2{margin:0;padding:8px 12px;font-size:13px;color:var(--dim);
border-bottom:1px solid var(--edge);letter-spacing:.05em}
#feed,#chain{max-height:420px;overflow-y:auto;font-family:var(--mono);font-size:12px}
.ev{padding:7px 12px;border-bottom:1px solid #1c2438;display:grid;
grid-template-columns:64px 130px 1fr;gap:8px}
.ev .ts{color:var(--dim)}.ev .act{word-break:break-all}.ev .det{color:var(--dim);
overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.act.block{color:var(--red)}.act.deny{color:var(--orange)}.act.tool{color:var(--blue)}
.empty{padding:20px;text-align:center;color:var(--dim)}
table{width:100%;border-collapse:collapse;font-family:var(--mono);font-size:12px}
th,td{padding:5px 10px;text-align:left;border-bottom:1px solid #1c2438;white-space:nowrap}
th{color:var(--dim);position:sticky;top:0;background:var(--panel)}
td.hash{color:var(--green)}td.prev{color:var(--dim)}
</style>
</head>
<body>
<header>
  <h1>🛡 Sentinel 控制台</h1><span class="tag">M6.5 minimal · 数据端点全部经鉴权链</span>
  <div id="conn"><input id="key" type="password" placeholder="粘贴 API Key（sk-…）">
  <button id="connect">连接</button></div>
</header>
<main>
  <div class="bar">
    <button id="verify-btn">校验哈希链</button>
    <span id="pause-wrap"><label><input type="checkbox" id="pause"> 暂停轮询</label></span>
    <span class="tag" id="stat"></span><span class="spacer"></span>
    <span class="bar" id="view-switch">
      <button id="tab-feed">拦截事件流</button><button id="tab-chain">哈希链浏览器</button>
    </span>
  </div>
  <div id="banner"></div>

  <div class="panel" id="p-feed"><h2>审计事件流（新→旧，2s 轮询 /v1/audit/tail）</h2>
    <div id="audit-tail"><div class="empty">输入 Key 连接后开始拉取</div></div></div>

  <div class="panel" id="p-chain" style="display:none"><h2>哈希链区块浏览器（sha256(prev+canonical)）</h2>
    <div id="chain-view"><div class="empty">与事件流同源：连接后展示 prev_hash→hash 链</div></div></div>
</main>
<script>
"use strict";
const $=id=>document.getElementById(id);
let key=localStorage.getItem("sentinel_key")||"";$("key").value=key;
let timer=null,lastEvents=[];

function hdr(){return{"X-API-Key":key}}
async function api(path){const r=await fetch(path,{headers:hdr()});
 if(r.status===401)throw new Error("401 未授权：Key 无效或已撤销");
 if(!r.ok)throw new Error(r.status+" "+(await r.text()).slice(0,120));return r.json()}

function clsFor(a){if(/block|inject/.test(a))return"block";if(/denied|limit/.test(a))return"deny";
 if(/tool|exec|search|calc/.test(a))return"tool";return""}

function renderFeed(evs){if(!evs.length){$("audit-tail").innerHTML='<div class="empty">暂无事件</div>';return}
 $("audit-tail").innerHTML=evs.map(e=>{
  const t=(e.ts||"").replace("T"," ").slice(5,23);
  const det=e.output_preview||e.reason||e.result_preview||"";
  return `<div class="ev"><span class="ts">${t}</span>`+
   `<span class="act ${clsFor(e.action||"")}">${e.action||"?"}`+
   `${e.result_status?` <span class="tag">${e.result_status}</span>`:""}</span>`+
   `<span class="det" title="${String(det).replace(/"/g,"&quot;")}">${String(det).slice(0,160)}</span></div>`
 }).join("")}

function renderChain(evs){if(!evs.length){$("chain-view").innerHTML='<div class="empty">暂无事件</div>';return}
 const rows=evs.map((e,i)=>`<tr><td>${e.seq??i}</td><td class="prev">${(e.prev_hash||"").slice(0,10)}…</td>`+
  `<td class="hash">${(e.hash||"").slice(0,10)}…</td><td>${e.action||"?"}</td>`+
  `<td class="prev">${(e.trace_id||"").slice(0,8)}</td></tr>`).join("");
 $("chain-view").innerHTML=`<table><thead><tr><th>#</th><th>prev_hash</th><th>hash</th>`+
  `<th>action</th><th>trace</th></tr></thead><tbody>${rows}</tbody></table>`}

async function poll(){try{const b=await api("/v1/audit/tail?n=80");lastEvents=b.events||[];
  renderFeed(lastEvents);renderChain(lastEvents);
  $("stat").textContent=`已连接 · 最近 ${lastEvents.length} 条`;
 }catch(err){$("stat").textContent="拉取失败："+err.message}}

function startPolling(){clearInterval(timer);poll();timer=setInterval(()=>{if(!$("pause").checked)poll()},2000)}

$("connect").onclick=()=>{key=$("key").value.trim();
 if(!key){$("stat").textContent="请输入 Key";return}
 localStorage.setItem("sentinel_key",key);startPolling()};
$("tab-feed").onclick=()=>{$("p-feed").style.display="";$("p-chain").style.display="none"};
$("tab-chain").onclick=()=>{$("p-feed").style.display="none";$("p-chain").style.display=""};
$("verify-btn").onclick=async()=>{const b=$("banner");
 try{const r=await api("/v1/audit/verify");
  b.className=r.ok?"ok":"bad";
  b.textContent=r.ok?`✅ 哈希链完整：${r.events} 条事件，锚点对齐`
    :`❌ 校验失败（${r.events} 条处）：${r.reason}`;
 }catch(err){b.className="bad";b.textContent="校验请求失败："+err.message}};
if(key)startPolling();
</script>
</body>
</html>
"""


def render_index_html() -> str:
    return _PAGE
