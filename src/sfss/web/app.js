/* SFSS 控制台 — 防火墙风格区域模型 + 侧边导航
 *
 * 区域模型与防火墙一致：
 *   - 区域（zone）是信任边界，由接入网关的 mTLS 证书决定，客户端不能自报；
 *   - 通道（channel）是区域间的显式放行规则，默认拒绝；
 *   - 当前接入区域只展示该区域被允许的操作（类似防火墙按接口组织规则）。
 * 区域清单、通道、显示文字全部来自后端接口（/v1/me 的 zones/labels、/v1/admin/effective-policy），前端不写死任何数据。
 */
const $ = (selector) => document.querySelector(selector);
// 门户身份：带网关时每个门户有自己的域名，页面在它的根路径上，门户由核心写进页面的标记给出（来自可信网关的
// 区域身份）；没有标记的是不经网关的部署，才按路径的第一段区分门户。
const portal = $("meta[name='sfss-portal']")?.content || location.pathname.split("/")[1] || "combined";
const state = { rolePermissions: { admin_pages: [], can_approve: false, can_transfer: true, capabilities: [] }, token: sessionStorage.getItem("sfss_token") || "", cookieSession: false, user: "", globalAdmin: false, approver: false, deploymentMode: "combined", page: "dashboard", objectCursor: null, outboundCursor: null, objectCount: 0, outboundCount: 0, objectLoading: false, outboundLoading: false, objectRefreshPending: false, outboundRefreshPending: false, sessionGeneration: 0 };
// 显示文字（状态、能力、审计动作、扫描器名、页面名……）不再写在前端：登录后由 /v1/me 的 labels 下发，
// 后端 src/sfss/labels.py 是唯一来源。下面的变量只是装载位置。
let statusNames = {}, outboundStatusNames = {}, actionNames = {};
let zoneNames = {}, capabilityNames = {}, kindNames = {}, zoneSourceNames = {}, zoneHealthNames = {};
let pageNames = {}, modeNames = {}, directionNames = {}, scannerNames = {}, scannerDetailNames = {};
let auditOutcomes = {}, auditPlaces = {}, objectStateOrder = [], outboundStateOrder = [];
let approvalStates = {}, approvalDecisions = {}, approvalNotices = {}, approvalDelivery = {}, smtpSecurity = {}, notifyChannels = {};
let approvalUsersCache = [];   // 审批流程页的审批人候选：用户管理列表里的普通账号（loadAdmin 填充）
let approvalLevelNames = [];   // 审批流程页可自定义的级别名称：各级别从这里选，不再手写（loadApprovalFlow 填充）
let approvalPortalSwitches = [];   // 审批流程页的审批入口开关：每项 {zone, input}，按区域目录里的数据区生成（renderApprovalPortals 填充）

/* ---- 区域目录与显示文字：全部来自后端接口 ----
 * 登录后 /v1/me 的 zones、labels、portal_titles 字段填充这里的内容。前端不再自带区域清单、通道说明、
 * 状态名或任何显示文字：后端的区域接口与 labels.py 是唯一来源。 */
let zoneCatalog = [];                 // 每项：id、kind、displayName、capabilities（已按部署方向过滤）、source、renamed、health
function applyServerZones(list){
  if(!Array.isArray(list)||!list.length) return;
  zoneCatalog = list.map(zone => ({ id:zone.id, kind:zone.kind, displayName:zone.display_name||zone.id,
    capabilities:zone.effective_capabilities||zone.capabilities||[], declared:zone.capabilities||[],
    source:zone.source, renamed:Boolean(zone.renamed), health:zone.health||{} }));
  zoneCatalog.forEach(zone => { zoneNames[zone.id] = zone.displayName; });
}
function applyLabels(labels){
  if(!labels) return;
  state.labels=labels;
  ({zones:zoneNames, capabilities:capabilityNames, kinds:kindNames, zone_sources:zoneSourceNames, zone_health:zoneHealthNames,
    object_states:statusNames, outbound_states:outboundStatusNames, audit_actions:actionNames, deployment_modes:modeNames,
    directions:directionNames, scanners:scannerNames, scanner_details:scannerDetailNames, pages:pageNames,
    audit_outcomes:auditOutcomes, audit_places:auditPlaces, object_state_order:objectStateOrder,
    outbound_state_order:outboundStateOrder, approval_states:approvalStates, approval_decisions:approvalDecisions,
    approval_notices:approvalNotices, approval_delivery:approvalDelivery, smtp_security:smtpSecurity,
    notify_channels:notifyChannels} = labels);
}
function applyVirusScanning(me){
  // 病毒扫描（ClamAV）是否在扫描链里由后端按实际生效的扫描器回答（/v1/me 的 virus_scanning）。
  // 页面上不显示“病毒扫描已关闭”的提示（2026-12-10 明确决定去掉，不要加回）；管理台「扫描器」页据此说明病毒库更新不可用。
  state.virusScanning=!(me.virus_scanning&&me.virus_scanning.enabled===false);
}
// 存储空间提醒横幅：/v1/me 的 storage_alert（只有平台管理员拿到；占用达到提醒阈值时 alert 为 true）。
function applyStorageAlert(alert){ const banner=$("#storage-alert-banner"), text=$("#storage-alert-text"); if(!banner) return; const on=Boolean(alert&&alert.alert===true&&typeof alert.used_percent==="number"); banner.hidden=!on; if(text) text.textContent=on?`文件所在磁盘已占用 ${alert.used_percent}%（提醒阈值 ${alert.alert_percent}%），到 100% 时上传会被拒绝。`:""; state.storageAlert=on?alert:null; }
function applyServerDirectory(me){
  applyLabels(me.labels); applyServerZones(me.zones);
  state.portalTitles=me.portal_titles||{}; applyPortalLayout();
  applyVirusScanning(me);
  applyStorageAlert(me.storage_alert);
  applyConfigurationState(me.configuration_state);
}
// 配置待应用的提示条：/v1/me 的 configuration_state（只有平台管理员拿到）。封存配置改过之后数据面被拒绝，这里写明原因、
// 本次启动以来的配置修改，以及要在服务器上做的三步；文字全部来自 labels.configuration_state。
function applyConfigurationState(current){
  const banner=$("#config-state-banner"); if(!banner) return;
  const on=Boolean(current&&current.accepted===false), words=(state.labels&&state.labels.configuration_state)||{};
  banner.hidden=!on; state.configurationState=on?current:null; if(!on) return;
  const reasons=$("#config-state-reasons"), commands=$("#config-state-commands"); reasons.replaceChildren(); commands.replaceChildren();
  const items=current.reasons||[], kinds=[...new Set(items.map(item=>item.kind))];
  kinds.forEach(kind=>{ const item=document.createElement("li"); item.append(document.createTextNode(words[kind]||kind));
    const detail=document.createElement("small"); detail.textContent=items.filter(entry=>entry.kind===kind).map(entry=>entry.detail).join("；");
    item.append(detail); reasons.append(item); });
  $("#config-state-title").textContent=words.title||""; $("#config-state-impact").textContent=words.impact||"";
  const changes=current.changes||[];
  $("#config-state-changes").textContent=(changes.length?(words.changes||"")+"：":"")+(changes.length
    ?changes.map(entry=>`${actionNames[entry.action]||entry.action}（${entry.actor}，${new Date(entry.timestamp*1000).toLocaleString()}）`).join("；")
    :(words.no_change_record||""));
  const reseal=kinds.some(kind=>kind==="fingerprint"||kind==="scanner_policy");       // 这两类靠停服 → 重新封存 → 启动解决
  $("#config-state-fix").textContent=reseal?(words.fix_by_reseal||""):(words.fix_by_operator||"");
  commands.hidden=!reseal;
  if(reseal) (words.commands||[]).forEach(line=>{ const step=document.createElement("li"), code=document.createElement("code"); code.textContent=line; step.append(code); commands.append(step); });
}
function zoneName(id){ return zoneNames[id] || id; }
const currentZone = portal === "combined" ? "development" : portal;
const inboundAvailable = () => state.deploymentMode === "inbound" || state.deploymentMode === "combined" || state.deploymentMode === "bidirectional";
const outboundAvailable = () => state.deploymentMode === "outbound" || state.deploymentMode === "combined" || state.deploymentMode === "bidirectional";

/* ---- 页面元数据（标题、副标题、加载器） ---- */
const PAGES = {
  "dashboard":          { eyebrow:"DASHBOARD",  title:"仪表盘",           subtitle:"区域接入状态、个人文件与审批记录" },
  "transfer-upload":    { eyebrow:"UPLOAD",     title:"上传文件",         subtitle:"上传进入隔离扫描，通过后红区可下载" },
  "transfer-submit":    { eyebrow:"SUBMIT",     title:"提交外发",         subtitle:"提交外发审批，通过后绿区可下载" },
  "transfer-download":  { eyebrow:"DOWNLOAD",   title:"已放行文件",       subtitle:"按当前区域显示可下载的已放行文件" },
  "approvals":          { eyebrow:"APPROVALS",  title:"待我审批",         subtitle:"外发申请按审批流程逐级处理；同级任一人处理即通过" },
  "zones":              { eyebrow:"ZONES",      title:"区域总览",         subtitle:"区域是信任边界；跨区通道默认拒绝" },
  "zone-mgmt":          { eyebrow:"MANAGE",     title:"区域管理",         subtitle:"隔离容器与区域增删改（立即生效）" },
  "policy-mgmt":        { eyebrow:"MANAGE",     title:"通道策略",         subtitle:"按实际配置生成的通道策略；登记的规则只读" },
  "wecom-mgmt":         { eyebrow:"MANAGE",     title:"企微工作流",       subtitle:"企业微信审批流模板配置" },
  "governance-objects": { eyebrow:"GOVERNANCE", title:"对象管控",         subtitle:"重新扫描、强制过期、查看隔离原因" },
  "governance-sessions":{ eyebrow:"GOVERNANCE", title:"活动会话",         subtitle:"区域绑定的会话与紧急撤销" },
  "governance-audit":   { eyebrow:"GOVERNANCE", title:"审计日志",         subtitle:"全局审计事件" },
  "governance-scanners":{ eyebrow:"GOVERNANCE", title:"扫描器",           subtitle:"ClamAV 病毒库与扫描器状态" },
  "system-config":      { eyebrow:"SYSTEM",     title:"传输配置",         subtitle:"安全、扫描与大文件传输策略" },
  "user-mgmt":          { eyebrow:"SYSTEM",     title:"用户管理",         subtitle:"用户增删改查，角色分配" },
  "role-mgmt":          { eyebrow:"SYSTEM",     title:"角色管理",         subtitle:"内置角色 + 自定义角色增删改查" },
  "system-tokens":      { eyebrow:"SYSTEM",     title:"服务令牌",         subtitle:"Agent 自动化传输令牌" },
  "storage-mgmt":       { eyebrow:"SYSTEM",     title:"存储管理",         subtitle:"存储空间占用、提醒阈值与后端配置" },
  "approval-flow":      { eyebrow:"SYSTEM",     title:"审批流程",         subtitle:"外发的逐级审批：级别、审批人、提醒与邮件通知" },
};
const ADMIN_PAGES = new Set(["zone-mgmt","policy-mgmt","wecom-mgmt","governance-objects","governance-sessions","governance-audit","governance-scanners","system-config","user-mgmt","role-mgmt","system-tokens","storage-mgmt"]);
/* 角色数据全部来自后端 /v1/admin/roles，前端不写死任何角色定义 */
let rolesCache=[];
function roleById(id){return rolesCache.find(r=>r.id===id)||null}
function roleLabel(id){const r=roleById(id);return r?r.label:id}
function syncRoleOptions(){
  const select=document.getElementById("user-form-role");
  if(select){
    const current=select.value;
    select.replaceChildren(...rolesCache.map(r=>{const o=document.createElement("option");o.value=r.id;o.textContent=r.label;return o;}));
    if(current&&rolesCache.some(r=>r.id===current))select.value=current;
    else if(rolesCache.some(r=>r.id==="user"))select.value="user";
  }
  const holder=document.getElementById("role-page-options");
  if(holder&&!holder.dataset.ready){
    holder.dataset.ready="1";
    const all=document.createElement("label");all.className="check-label";
    const allBox=document.createElement("input");allBox.type="checkbox";allBox.className="role-page";allBox.value="*";
    all.append(allBox,document.createTextNode(" 全部管理页面"));
    holder.append(all);
    [...document.querySelectorAll(".nav-item[data-page]")]
      .filter(item=>ADMIN_PAGES.has(item.dataset.page))
      .forEach(item=>{
        const label=document.createElement("label");label.className="check-label";
        const box=document.createElement("input");box.type="checkbox";box.className="role-page";box.value=item.dataset.page;
        const text=(item.querySelector(".nav-label")?.textContent||item.textContent||item.dataset.page).trim();
        label.append(box,document.createTextNode(" "+text));
        holder.append(label);
      });
  }
}

function toast(message){ const el=$("#toast"); el.textContent=message; el.classList.add("show"); clearTimeout(window.toastTimer); window.toastTimer=setTimeout(()=>el.classList.remove("show"),2600); }
async function api(path, options={}){
  const headers = new Headers(options.headers || {});
  if(state.token) headers.set("Authorization",`Bearer ${state.token}`);
  if(!state.token && !["GET","HEAD"].includes((options.method||"GET").toUpperCase()) && path!=="/v1/auth/login") headers.set("X-SFSS-CSRF","1");
  if(portal==="green"||portal==="red") headers.set("X-SFSS-Zone",portal);
  if(portal==="admin") headers.set("X-SFSS-Gateway-Role","admin");
  if(options.json){ headers.set("Content-Type","application/json"); options.body=JSON.stringify(options.json); }
  const response=await fetch(path,{...options,headers,credentials:"same-origin"});
  if(response.status===401){
    if(path==="/v1/auth/login" || !state.token){ logout(); throw new Error("用户名或密码错误"); }
    // 入口不匹配时,会话本身可能仍有效:找到它所属的门户并自动跳转过去
    const target=await findSessionEntrance();
    if(target && target!==portal && target!=="development"){
      toast(`当前登录会话属于${target==="admin"?"管理员后台":zoneNames[target]+"门户"},正在跳转…`);
      location.replace(target==="admin"?"/admin":`/${target}`);
      throw new Error("正在跳转到正确的门户…");
    }
    logout(); throw new Error("登录已失效,请重新登录");
  }
  if(response.status===403 && path==="/v1/auth/login"){
    // SSO 部署里登录框只留给本机管理员，且只在管理台入口提供：其余账号或其它入口一律提示改用 SSO（服务端不校验口令）。
    let data={}; try{data=await response.json()}catch{}
    const message={sso_required:"请使用企业 SSO 登录", admin_entrance_only:"管理员请从管理台登录"}[data.code];
    const error=new Error(message||"用户名或密码错误");
    error.ssoRequired=Boolean(message); logout(); throw error;
  }
  if(!response.ok){ let data={}; try{data=await response.json()}catch{} throw new Error(runtimeMessage(data.error)||data.error||`请求失败 (${response.status})`); }
  const data=response.status===204 ? null : await response.json();
  if(data&&data.restart_required===true) void refreshRuntimeState();     // 保存了要停服才生效的配置：管理台顶部的提示条立即出现
  return data;
}
// 数据面因“配置待应用”被拒绝时，把后端那句英文换成给人看的说法（文字来自 labels；还没拿到词汇时保留原样）。
function runtimeMessage(error){ return error==="production runtime configuration is not in the accepted state"?(state.labels?.configuration_state?.user_message||error):""; }
// 重新读取 /v1/me：管理台顶部的提示条（配置待应用、存储空间提醒）随之更新。
async function refreshRuntimeState(){ try{ applyServerDirectory(await api("/v1/me")); }catch{} }
async function findSessionEntrance(){
  if(!state.token) return null;
  const probes=[
    {zone:"development", headers:{}},                    // 裸请求 = development 入口
    {zone:"green",  headers:{"X-SFSS-Zone":"green"}},
    {zone:"red",    headers:{"X-SFSS-Zone":"red"}},
    {zone:"admin",  headers:{"X-SFSS-Gateway-Role":"admin"}},
  ];
  for(const probe of probes){
    try{
      const response=await fetch("/v1/me",{headers:{Authorization:`Bearer ${state.token}`,...probe.headers}});
      if(response.ok) return probe.zone;
    }catch{}
  }
  return null;
}
async function downloadFile(path,record,zone){
  const headers={"X-SFSS-Zone":zone};if(state.token)headers.Authorization=`Bearer ${state.token}`;
  let handle=null;
  if("showSaveFilePicker" in window){
    handle=await window.showSaveFilePicker({suggestedName:record.filename});
  }else if(record.size>256*1024*1024){
    throw new Error("当前浏览器不支持大文件流式保存，请使用 sfss-agent 断点续传下载");
  }
  const response=await fetch(path,{headers});
  if(response.status===401){logout();throw new Error("登录已失效，请重新登录");}
  if(!response.ok){let data={};try{data=await response.json()}catch{}throw new Error(data.error||"下载失败");}
  if(!handle){
    const blob=await response.blob();const url=URL.createObjectURL(blob);const a=document.createElement("a");
    a.href=url;a.download=record.filename;document.body.append(a);a.click();a.remove();URL.revokeObjectURL(url);return;
  }
  if(!response.body)throw new Error("浏览器没有提供下载数据流");
  const writable=await handle.createWritable({keepExistingData:false});let received=0;
  try{
    const reader=response.body.getReader();
    while(true){const {done,value}=await reader.read();if(done)break;await writable.write(value);received+=value.byteLength;}
    if(received!==record.size)throw new Error(`下载不完整：预期 ${record.size} 字节，实际 ${received} 字节`);
    await writable.close();
  }catch(err){try{await writable.abort();}catch{}throw err;}
}
function showLogin(){ $("#login-view").hidden=false; $("#app-view").hidden=true; clearLoginForm(); }
function clearLoginForm(){ const form=$("#login-form"); if(form){ $("#username").value=""; $("#password").value=""; $("#login-error").hidden=true; } }
document.addEventListener("DOMContentLoaded",()=>{ const u=$("#username"); if(u){ u.setAttribute("autocomplete","off"); } });
// SSO 可用性探测：未登录时 GET /v1/auth/sso/login?probe=1 —— 带 probe 时服务端只回答“是否启用”
// （oidc 部署 200，未启用 404），不登记待完成登录、不写审计。不带 probe 的访问才是真正发起 SSO。
// SSO 可用时登录页默认只引导 SSO：账号口令框只留给本机应急管理员，须经“应急登录”手动切换才显示。
let ssoLoginAvailable=false;
// 应急登录只在管理台入口提供：绿区、红区门户只引导 SSO，管理员的口令不在用户门户上输入。
function showLocalLogin(show){
  const local=$("#local-login"), toggle=$("#sso-switch-local"); if(!local||!toggle) return;
  const offered=!ssoLoginAvailable||portal==="admin";
  local.hidden=!show||!offered; toggle.hidden=show||!offered;
}
function applyAuthBackend(backend){
  // SSO 部署：人员账号由身份服务自动创建，本地口令只能在主机上用 sfss-admin 设置，网页不提供这两项操作。
  state.authBackend=backend==="oidc"?"oidc":"local";
  const add=$("#user-add-btn"); if(add) add.hidden=(state.authBackend==="oidc");
}
document.addEventListener("DOMContentLoaded",async()=>{
  const link=$("#sso-login"); if(!link) return;
  try{ ssoLoginAvailable=(await fetch("/v1/auth/sso/login?probe=1",{redirect:"manual"})).status!==404; }
  catch{ ssoLoginAvailable=true; }
  link.hidden=!ssoLoginAvailable; $("#sso-hint").hidden=!ssoLoginAvailable;
  showLocalLogin(!ssoLoginAvailable);
});
$("#sso-switch-local")?.addEventListener("click",()=>{ showLocalLogin(true); $("#username")?.focus(); });
function showApp(){ $("#login-view").hidden=true; $("#current-user").textContent=state.user; }
// 退出登录后整页重载：上一位用户的管理数据不留在页面和模块状态里（2026-12 的安全审计）。
// 只有这个页面确实登录过人才重载：api() 遇到 401 也会调用这里，而未登录打开页面时 /v1/me 就是 401——那时也重载，
// 页面就一直“启动 → 401 → 重载”，登录不了（REL-2026.12.23-02 就是这样，2026-12-24 回退）。
// tests/test_web_admin.js 在假 DOM 里执行这段流程；真实浏览器里的检查是 page-checks/logout-loop-check.py（发布工具目录）。
function logout(){ const signedIn=Boolean(state.user); state.sessionGeneration++; state.token=""; state.cookieSession=false; state.user=""; state.globalAdmin=false; state.approver=false; state.approvalApprover=false; state.storageAlert=null; state.configurationState=null; setApprovalBadge(0); sessionStorage.removeItem("sfss_token"); const banner=$("#storage-alert-banner");if(banner)banner.hidden=true; const configBanner=$("#config-state-banner");if(configBanner)configBanner.hidden=true; showLogin(); if(signedIn&&typeof location!=="undefined"&&location.replace)location.replace(location.pathname); }
async function performLogout(){try{await api("/v1/auth/logout",{method:"POST"});}catch{}finally{logout();}}
function applyPortalLayout(){
  // 门户标题（品牌名与登录框标题）由后端按区域当前的显示名下发（/v1/me 的 portal_titles）。
  const titles=(state.portalTitles||{})[portal]; if(!titles) return;
  document.title=titles.brand; $("#portal-login-title").textContent=titles.login;
}
/* 登录页在登录之前就要显示所在门户的标题：/health?portal=1 是各网关都放行的公开接口（不带参数时就是
   最小的存活探针），网关会带上区域身份，后端据此返回该门户的标题；登录后 /v1/me 的 portal_titles 再覆盖一次。 */
async function loadPortalTitle(){
  try{
    const health=await (await fetch("/health?portal=1",{credentials:"same-origin"})).json();
    if(health.portal&&health.portal.zone&&health.portal.login){
      state.portalTitles={...state.portalTitles,[health.portal.zone]:{brand:health.portal.brand,login:health.portal.login}};
      applyPortalLayout();
    }
  }catch{}
}
loadPortalTitle();

/* ---- XTUI 主题切换：手动选择持久化，未选择时跟随系统偏好（登录页与顶栏按钮状态同步） ---- */
(function bindThemeToggle(){
  const buttons=[...document.querySelectorAll(".theme-toggle")];
  if(!buttons.length) return;
  const root=document.documentElement;
  const sync=()=>{
    const dark=root.getAttribute("data-theme")==="dark";
    buttons.forEach(button=>{
      button.setAttribute("aria-pressed", String(dark));
      button.textContent = dark ? "☀" : "☾";
      button.title = dark ? "切换到浅色主题" : "切换到深色主题";
    });
  };
  const toggle=()=>{
    const next=root.getAttribute("data-theme")==="dark" ? "light" : "dark";
    root.setAttribute("data-theme", next);
    try{ localStorage.setItem("sfss-theme", next); }catch{}
    sync();
  };
  buttons.forEach(button=>{ button.onclick=toggle; });
  sync();
})();

$("#login-form")?.addEventListener("submit",async event=>{
  event.preventDefault(); const error=$("#login-error"); error.hidden=true;
  try{ const result=await api("/v1/auth/login",{method:"POST",json:{username:$("#username").value,password:$("#password").value}}); state.sessionGeneration++;clearLoginForm(); state.token=result.token||"";state.cookieSession=result.session_transport==="cookie";if(state.token)sessionStorage.setItem("sfss_token",state.token);else sessionStorage.removeItem("sfss_token"); const me=await api("/v1/me");applyAuthBackend(me.auth_backend);state.user=me.username;state.globalAdmin=me.global_admin;state.approver=Boolean(me.approver);state.approvalApprover=Boolean(me.approval_approver);state.deploymentMode=me.deployment_mode||"combined";
    if(me.role_permissions){var _rp=me.role_permissions;
      state.rolePermissions={admin_pages:_rp.admin_pages||[],capabilities:_rp.capabilities||[],
        can_approve:Boolean(_rp.can_approve),
        can_transfer:_rp.can_transfer===1||_rp.can_transfer===true};}
    state.userRole=me.role||"user";applyServerDirectory(me);toast(`已登录:${state.user}${me.global_admin?"(平台管理员)":""}`);showApp(); await loadHealth(); await renderConsole(); }
  catch(err){ if(err.ssoRequired) showLocalLogin(false); error.textContent=err.message; error.hidden=false; }
});
$("#logout")?.addEventListener("click",performLogout);

async function loadHealth(){ if(!pageVisible("zones"))return; try{const health=await api("/health"); $("#scanner-state").textContent=health.status==="ok"?"服务在线":"服务异常";}catch{} }

/* ---- 控制台渲染：顶栏区域徽标 + 侧边导航过滤 ---- */
function zoneChipText(){
  if(currentZone==="green") return "区域：绿区 · 网关接入";
  if(currentZone==="red") return "区域：红区 · 网关接入";
  if(currentZone==="admin") return "区域：管理区 · 管理网关";
  return "区域：开发控制台 · 未分区";
}
function modeText(){ return modeNames[state.deploymentMode] || state.deploymentMode || "—"; }
function transferAllowed(cap){
  const rp=state.rolePermissions||{};
  const enabled=cap.startsWith("inbound_")?inboundAvailable():outboundAvailable();
  const zoneCaps=zoneCatalog.find(z=>z.id===currentZone)?.capabilities||[];
  return enabled&&!state.globalAdmin&&(rp.can_transfer===1||rp.can_transfer===true)&&
    (currentZone==="development"||zoneCaps.includes(cap))&&(rp.capabilities||[]).includes(cap);
}
function pageVisible(page){
  const rp=state.rolePermissions||{};
  const adminPages=rp.admin_pages||[];
  const isAdmin=state.globalAdmin||adminPages.includes("*");
  const hasPage=isAdmin||adminPages.includes(page);
  // 文件传输页面按传输权限+区域过滤
  if(page==="transfer-upload")   return !isAdmin&&transferAllowed("inbound_upload");
  if(page==="transfer-submit")   return !isAdmin&&transferAllowed("outbound_upload");
  if(page==="transfer-download") return !isAdmin&&(transferAllowed("inbound_download")||transferAllowed("outbound_download"));
  if(page==="zones") return hasPage||adminPages.includes("zone-mgmt");
  if(page==="dashboard") return isAdmin||adminPages.length>0;
  // 待我审批：外发已部署，且本账号是审批流程里的指定审批人（审批人是域用户，在区域门户处理待办）
  if(page==="approvals") return outboundAvailable()&&Boolean(state.approvalApprover);
  // 审批流程只能由平台管理员配置（后端同样只接受平台管理员）
  if(page==="approval-flow") return isAdmin;
  // 管理页面按角色权限过滤
  if(ADMIN_PAGES.has(page)||["zone-mgmt","policy-mgmt","wecom-mgmt"].includes(page)) return hasPage;
  return false;
}
function refreshNav(){
  document.querySelectorAll(".nav-item").forEach(item=>{
    const page=item.dataset.page;
    const visible=pageVisible(page);
    item.hidden=!visible;
    item.classList.toggle("active",state.page===page);
  });
  document.querySelectorAll(".nav-group").forEach(group=>{
    const items=[...group.querySelectorAll(".nav-item")];
    group.hidden=items.length>0 && items.every(item=>item.hidden);
  });
  $("#sidenav-mode").textContent=`模式：${modeText()}`;
  $("#current-zone-chip").textContent=zoneChipText();
  $("#current-zone-chip").hidden=!pageVisible("zones");
  $("#scanner-state").closest(".health").hidden=!pageVisible("zones");
  $("#sidenav-mode").closest(".sidenav-foot").hidden=!pageVisible("zones");
}
async function showPage(page){
  if(!pageVisible(page)) page=Object.keys(PAGES).find(pageVisible)||"no-access";
  state.page=page;
  refreshNav();
  const denied=(portal==="admin"&&!state.globalAdmin)||page==="no-access";
  document.querySelectorAll(".page").forEach(section=>{ section.hidden = denied ? section.id!=="denied-view" : section.id!==`page-${page}`; });
  $("#app-view").hidden=false;
  if(denied){
    $("#page-eyebrow").textContent="ACCESS DENIED";
    $("#page-title").textContent="无权访问";
    $("#page-subtitle").textContent="当前账号在此入口没有可用操作";
    $("#denied-text").textContent=`请使用账号 ${state.user} 有权限的门户登录。`;
    return;
  }
  const meta={...(PAGES[page]||PAGES.dashboard)};
  // 按当前接入区域语义化传输页：绿区=传入上传+审批文件下载；非绿区=外发提交+传入下载
  if(page==="transfer-inbound"&&(currentZone!=="green"&&currentZone!=="development")){
    meta.title="传入文件 · 受控下载"; meta.subtitle="仅展示已放行、供本人下载的传入文件";
  }
  if(page==="transfer-outbound"&&currentZone==="green"){
    meta.title="审批文件 · 下载"; meta.subtitle="仅展示审批通过并放行至绿区、供本人下载的文件";
  }
  if(state.globalAdmin&&(page==="transfer-inbound"||page==="transfer-outbound")){
    meta.subtitle="平台管理员不参与文件传输："+meta.subtitle;
  }
  $("#page-eyebrow").textContent=meta.eyebrow; $("#page-title").textContent=meta.title; $("#page-subtitle").textContent=meta.subtitle;
  await loadPage(page);
}
async function loadPage(page){
  if(!pageVisible(page)||(portal==="admin"&&!state.globalAdmin))return;
  try{
    if(page==="dashboard"){
      $("#dashboard-zone-summary").hidden=!pageVisible("zones");
      if(pageVisible("zones"))renderZoneOverview("#dashboard-zone-rows");
      void loadDashboardPersonal();
      if(state.globalAdmin){ $("#dashboard-admin").hidden=false; await loadAdmin(); } else { $("#dashboard-admin").hidden=true; }
    }
    else if(page==="transfer-upload"){
      await loadObjects();
    }
    else if(page==="transfer-submit"){
      await loadOutbound();
    }
    else if(page==="transfer-download"){
      await loadDownloadPage();
    }
    else if(page==="approvals"){ await loadApprovals(); }
    else if(page==="zones"){ await loadZonesPage(); }
    else if(page==="zone-mgmt"){ await loadZoneMgmt(); }
    else if(page==="policy-mgmt"){ await loadPolicyMgmt(); }
    else if(page==="wecom-mgmt"){ await loadWecomMgmt(); }
    else if(page==="governance-scanners"){ void loadClamavDatabase(); await loadAdmin(); }
    else if(page==="storage-mgmt"){ await loadStorageMgmt(); }
    else if(page==="system-config"){ void loadContentTypes(); }
    else if(page==="user-mgmt"||page==="role-mgmt"){ await loadAdmin(); void loadRoles(); }
    else if(page==="approval-flow"){ await loadAdmin(); await loadApprovalFlow(); void loadSensitiveKeywords(); }
    else if(ADMIN_PAGES.has(page)){ await loadAdmin(); }
  }catch(err){ toast(err.message); }
}
document.querySelectorAll(".nav-item").forEach(item=>{ item.onclick=()=>{ void showPage(item.dataset.page); }; });
/* 一级导航折叠：分组标题可点击收起/展开，状态持久化 */
(function bindCollapsibleNav(){
  const key="sfss-nav-collapsed";
  let collapsed=new Set();
  try{ collapsed=new Set(JSON.parse(localStorage.getItem(key)||"[]")); }catch{}
  document.querySelectorAll(".nav-group-toggle").forEach(toggle=>{
    const group=toggle.closest(".nav-group");
    const name=group.dataset.group||group.querySelector(".nav-item")?.dataset.page||"";
    const apply=()=>{ const open=!collapsed.has(name);
      toggle.setAttribute("aria-expanded",String(open));
      group.classList.toggle("collapsed",!open); };
    toggle.onclick=()=>{ collapsed.has(name)?collapsed.delete(name):collapsed.add(name);
      try{ localStorage.setItem(key,JSON.stringify([...collapsed])); }catch{}
      apply(); };
    apply();
  });
})();
$("#page-refresh").onclick=async()=>{ await loadPage(state.page); toast("当前页面已刷新"); };

async function renderConsole(){
  refreshNav();
  void refreshApprovalBadge();
  await showPage("dashboard");
}

/* ---- 区域总览：区域清单与健康状态来自 /v1/me 的 zones；通道来自 /v1/admin/effective-policy ---- */
function zoneStatus(zone){
  if(zone.kind==="management") return {label:"管理入口",cls:"status-enabled",detail:""};
  const health=zone.health||{}, status=health.status||"unknown";
  const cls=status==="healthy"?"status-enabled":status==="stale"?"status-disabled":"status-muted";
  const detail=health.last_seen_seconds_ago==null?"":`${health.last_seen_seconds_ago} 秒前收到心跳`;
  return {label:zoneHealthNames[status]||status,cls,detail};
}
function zoneChip(id){
  const chip=document.createElement("span"); chip.className=`zone ${id}`; chip.textContent=zoneName(id); return chip;
}
function emptyBlock(className,text){
  const block=document.createElement("div"); block.className=className; block.textContent=text; return block;
}
function renamedTag(){
  const tag=document.createElement("span"); tag.className="tag"; tag.textContent="已改名"; return tag;
}
function renderZoneOverview(selector){
  const rows=$(selector); if(!rows) return; rows.replaceChildren();
  if(!zoneCatalog.length){ rows.append(emptyBlock("zone-brief-empty","区域目录尚未加载。")); return; }
  zoneCatalog.forEach(zone=>{
    const status=zoneStatus(zone);
    const item=document.createElement("div"); item.className="zone-brief-item";
    const name=document.createElement("strong"); name.append(zoneChip(zone.id)); if(zone.renamed) name.append(renamedTag());
    const cap=document.createElement("span");
    cap.textContent=zone.kind==="management"?"管理与审批，不参与文件传输":
      (zone.capabilities||[]).map(item=>capabilityNames[item]||item).join(" / ")||"—";
    const stateEl=document.createElement("span"); stateEl.className=status.cls; stateEl.textContent=status.label;
    if(status.detail) stateEl.title=status.detail;
    item.append(name,cap,stateEl); rows.append(item);
  });
}
function renderZonesTable(){
  const rows=$("#zone-rows"); if(!rows) return; rows.replaceChildren();
  if(!zoneCatalog.length){ rows.append(emptyRow(5,"区域目录尚未加载。")); return; }
  zoneCatalog.forEach(zone=>{
    const tr=document.createElement("tr"); const status=zoneStatus(zone);
    const name=document.createElement("td"); name.append(zoneChip(zone.id)); if(zone.renamed) name.append(renamedTag());
    const health=document.createElement("td"); health.className="health-cell";
    const badge=document.createElement("span"); badge.className=status.cls; badge.textContent=status.label; health.append(badge);
    if(status.detail) health.append(document.createTextNode(status.detail));
    tr.append(name, cell(kindNames[zone.kind]||zone.kind),
      cell(zone.kind==="management"?"管理与审批，不参与文件传输":
        (zone.capabilities||[]).map(item=>capabilityNames[item]||item).join(" / ")||"—","wrap"),
      cell(zoneSourceNames[zone.source]||zone.source||"—"), health);
    rows.append(tr);
  });
}
function flowStep(text){ const step=document.createElement("span"); step.className="flow-step"; step.textContent=text; return step; }
function flowArrow(){ const arrow=document.createElement("span"); arrow.className="flow-arrow"; arrow.setAttribute("aria-hidden","true"); arrow.textContent="→"; return arrow; }
function renderChannels(policy){
  const list=$("#channel-list"); if(!list) return; list.replaceChildren();
  if(!policy){ list.append(emptyBlock("empty-cell","仅平台管理员可以查看通道的实际配置。")); return; }
  const directions=Object.entries(policy.directions||{});
  directions.forEach(([direction,channel])=>{
    const deployed=Boolean(channel.deployed), on=deployed&&Boolean(channel.enabled);
    const card=document.createElement("div"); card.className=`channel${on?"":" channel-off"}`;
    const head=document.createElement("div"); head.className="channel-head";
    const title=document.createElement("strong"); title.textContent=`${directionNames[direction]||direction}通道`;
    const badge=document.createElement("span"); badge.className=on?"status-enabled":"status-muted";
    badge.textContent=!deployed?"未部署":channel.enabled?"已启用":"已关闭";
    head.append(title,badge);
    const flow=document.createElement("div"); flow.className="flow";
    if(deployed){
      flow.append(zoneChip(channel.source_zone));
      (channel.steps||[]).forEach(key=>{
        flow.append(flowArrow(), flowStep((policy.steps||{})[key]||(policy.scanner_names||{})[key]||scannerNames[key]||scannerDetailNames[key]||key));
      });
      flow.append(flowArrow(), zoneChip(channel.destination_zone));
    } else flow.append(flowStep("本部署未启用这个方向"));
    const meta=document.createElement("dl"); meta.className="channel-meta";
    const add=(term,value,className)=>{ const dt=document.createElement("dt"); dt.textContent=term;
      const dd=document.createElement("dd"); if(className) dd.className=className; dd.textContent=value; meta.append(dt,dd); };
    add("来源网段",(channel.upload_source_cidrs||[]).join(", ")||"—","cidr-list");
    add("文件有效期",channel.download_ttl_hours?`放行后 ${channel.download_ttl_hours} 小时`:channel.retention_label||"—");
    add("审批",channel.approval?`${(policy.approval_providers||{})[channel.approval.provider]||channel.approval.provider}，超时 ${channel.approval.timeout_label}`:"不需要审批");
    if(deployed) add("允许的分类",(channel.allowed_classifications||[]).map(name=>(policy.classifications||{})[name]||name).join(", ")||
      (policy.classifications||{})[channel.classification]||"—");
    card.append(head,flow); if(deployed) card.append(meta); list.append(card);
  });
  const note=$("#channels-note");
  if(note) note.textContent=policy.generated_at?`按实际配置生成于 ${new Date(policy.generated_at*1000).toLocaleTimeString()}`:"";
}
async function loadZonesPage(){
  renderZonesTable(); renderChannels(state.effectivePolicy);
  try{ applyServerDirectory(await api("/v1/me")); }catch{}             // 健康状态每次进入页面都刷新
  renderZonesTable();
  if(state.globalAdmin){ try{ state.effectivePolicy=await api("/v1/admin/effective-policy"); }catch{ state.effectivePolicy=null; } }
  renderChannels(state.effectivePolicy);
}
function renderEffectiveZones(){
  const rows=$("#effective-zone-rows"); if(!rows) return; rows.replaceChildren();
  if(!zoneCatalog.length){ rows.append(emptyRow(5,"区域目录尚未加载。")); return; }
  zoneCatalog.forEach(zone=>{
    const tr=document.createElement("tr"); const status=zoneStatus(zone);
    const name=document.createElement("td"); name.append(zoneChip(zone.id)); if(zone.renamed) name.append(renamedTag());
    const health=document.createElement("td"); const badge=document.createElement("span"); badge.className=status.cls; badge.textContent=status.label; health.append(badge);
    const action=document.createElement("td"); action.append(actionButton("重命名",()=>renameZone(zone)));
    tr.append(name,cell(kindNames[zone.kind]||zone.kind),cell(zoneSourceNames[zone.source]||zone.source||"—"),health,action);
    rows.append(tr);
  });
}
async function renameZone(zone){
  const name=window.prompt(`区域“${zone.displayName}”的显示名（留空恢复默认名，最多 32 个字符）`,zone.displayName);
  if(name===null) return;
  try{
    await api(`/v1/admin/zones/${encodeURIComponent(zone.id)}`,{method:"PUT",json:{display_name:name}});
    applyServerDirectory(await api("/v1/me")); renderEffectiveZones(); toast("显示名已保存");
  }catch(err){ toast(err.message); }
}
function renderRoleMatrix(){
  const rows=$("#role-matrix-rows"); if(!rows) return; rows.replaceChildren();
  if(!rolesCache.length){ rows.append(emptyRow(5,"角色尚未加载。")); return; }
  rolesCache.forEach(role=>{
    const caps=(role.capabilities||[]).map(item=>capabilityNames[item]||item);
    const pages=(role.admin_pages||[]).includes("*")?"全部":(role.admin_pages||[]).map(item=>pageNames[item]||item).join("、")||"—";
    const tr=document.createElement("tr");
    tr.append(cell(role.label||role.id),cell(role.can_transfer?(caps.join(" / ")||"可传输"):"—","wrap"),cell(role.can_approve?"可审批":"—"),
      cell(pages),cell(role.description||"—"));
    rows.append(tr);
  });
}

/* ---- 管理员数据加载（分发到各页面容器） ---- */
async function loadDashboardPersonal(){
  // 仪表盘只显示“我自己的”记录与状态：传入对象 + 外发审批流。
  const inboundRows=$("#dash-inbound-rows"); const outboundRows=$("#dash-outbound-rows");
  if(!inboundRows||!outboundRows) return;
  inboundRows.replaceChildren(); outboundRows.replaceChildren();
  const inboundTitle=$("#dash-inbound-title"); if(inboundTitle) inboundTitle.textContent=state.globalAdmin?"全部用户的传入记录":"我的传入记录";
  $("#dash-inbound-hint").textContent=state.globalAdmin?"平台管理员可查看全部用户的文件；下载请用普通账号":"仅本人可见";
  const outboundCard=$("#dashboard-outbound"); if(outboundCard) outboundCard.hidden=!outboundAvailable();
  try{
    const [objects,outbound]=await Promise.all([
      inboundAvailable()?api("/v1/objects?limit=20"):{objects:[]},
      outboundAvailable()?api("/v1/outbound?limit=20"):{transfers:[]}
    ]);
    const visible=(objects.objects||[]).filter(obj=>portal!=="red"||obj.state==="released");
    if(!visible.length){ inboundRows.append(emptyRow(6,inboundAvailable()?"暂无传入记录":"本部署未启用传入")); }
    visible.forEach(obj=>{
      const tr=document.createElement("tr");
      const file=document.createElement("td");file.className="file-cell";
      const strong=document.createElement("strong");strong.textContent=obj.filename;
      const small=document.createElement("small");small.textContent=(state.globalAdmin&&obj.uploader?`${obj.uploader} · `:"")+new Date(obj.created_at*1000).toLocaleString();
      file.append(strong,small);
      const status=document.createElement("td");const badge=document.createElement("span");
      badge.className=`badge ${obj.state}`;badge.textContent=statusNames[obj.state]||obj.state;status.append(badge);
      const action=document.createElement("td");
      if(!state.globalAdmin&&portal!=="green"&&obj.state==="released"){
        const button=document.createElement("button");button.className="secondary download";button.textContent="下载";
        button.onclick=()=>downloadObject(obj);action.append(button);
      } else action.textContent="—";
      tr.append(file,cell(obj.media_type),status,scanDetailsCell(obj),cell(formatSize(obj.size)),action);
      inboundRows.append(tr);
    });
    const transfers=(outbound.transfers||[]).filter(t=>portal!=="green"||t.state==="released_to_green");
    if(!transfers.length){ outboundRows.append(emptyRow(6,outboundAvailable()?"暂无外发与审批记录":"本部署未启用外发")); }
    transfers.forEach(transfer=>{
      const tr=document.createElement("tr");
      const file=document.createElement("td");file.className="file-cell";
      const strong=document.createElement("strong");strong.textContent=transfer.filename;
      const small=document.createElement("small");small.textContent=new Date(transfer.created_at*1000).toLocaleString();
      file.append(strong,small);
      const status=document.createElement("td");const badge=document.createElement("span");
      badge.className=`badge ${transfer.state}`;badge.textContent=outboundStatusNames[transfer.state]||transfer.state;status.append(badge);
      const expiry=transfer.download_expires_at||transfer.approval_expires_at;
      tr.append(file,cell(transfer.classification||"—"),status,scanDetailsCell({...transfer,direction:"outbound"}),cell(transfer.approval_actor||"—"),
                cell(expiry?new Date(expiry*1000).toLocaleString():"—"));
      outboundRows.append(tr);
    });
  }catch(err){ toast(err.message); }
}
function emptyRow(colspan,text){const tr=document.createElement("tr");const td=document.createElement("td");
  td.colSpan=colspan;td.className="empty-cell";td.textContent=text;tr.append(td);return tr;}

/* “系统”组每个子页面顶部的待审批外发卡片 + 侧边栏徽标 */
function renderPendingApprovals(list){
  const count=Array.isArray(list)?list.length:0;
  const badge=$("#pending-approvals-badge");
  if(badge){ badge.hidden=count<=0; badge.textContent=String(count); }
  // 审批数量也写入页面标题徽标（仪表盘可见）
  const hint=$("#dash-outbound-hint");
  if(hint && count>0) hint.textContent=`${count} 条待审批——可在下方操作`;
}

async function loadAdmin(){
  try{const [data,config,serviceTokens,humanSessions,rolesData]=await Promise.all([api("/v1/admin/overview"),api("/v1/admin/config"),api("/v1/admin/service-tokens"),api("/v1/admin/sessions"),api("/v1/admin/roles").catch(()=>({roles:[]}))]);
  applyStorageAlert(data.storage);
    rolesCache=rolesData.roles||[];syncRoleOptions();
    const roleMap=Object.fromEntries(rolesCache.map(r=>[r.id,r.label]));
    const rolePages=Object.fromEntries(rolesCache.map(r=>[r.id,r.admin_pages||[]]));$("#metric-users").textContent=data.counts.users;$("#metric-objects").textContent=data.counts.objects;$("#metric-bytes").textContent=formatSize(data.counts.bytes);$("#metric-storage-available").textContent=formatSize(data.storage?.available_bytes||0);$("#metric-active-uploads").textContent=data.counts.active_uploads||0;$("#metric-staged-bytes").textContent=formatSize(data.counts.staged_bytes||0);$("#metric-scan-jobs").textContent=(data.queue?.queued||0)+(data.queue?.running||0);$("#metric-audit-chain").textContent=`已验证 ${data.audit_chain?.events||0} 条`;const metricsTime=$("#metrics-time"); if(metricsTime) metricsTime.textContent=`数据时间 ${new Date().toLocaleTimeString()}`;
    $("#config-retention").value=config.retention_hours;$("#config-upload").value=config.max_upload_mb;$("#config-chunk").value=config.multipart_chunk_mb;$("#config-upload-session").value=config.upload_session_hours;$("#config-active-uploads").value=config.max_active_uploads_per_user;$("#config-staged-gb").value=config.max_staged_gb_per_user;$("#config-min-free-gb").value=config.min_free_gb;configureScannerSelector(config);configureClamavLimit(config);$("#config-clam-host").value=config.clamav_host;$("#config-clam-port").value=config.clamav_port;$("#config-clam-stream").value=config.clamav_stream_max_mb;$("#config-yara").value=config.yara_rules;$("#service-token-hours").max=config.service_token_max_hours;if(Number($("#service-token-hours").value)>config.service_token_max_hours)$("#service-token-hours").value=config.service_token_max_hours;
    const outboundOn=outboundAvailable();
    document.querySelectorAll("[data-outbound-only]").forEach(el=>{
      // 只管理页内元素（表单/表格卡片），绝不动 .page 级别的 hidden——
      // 页面可见性由 showPage() 唯一控制，loadAdmin() 越权翻开会造成多页叠加渲染。
      if(!el.classList.contains("page")) el.hidden=!outboundOn;
    });
    let outboundPolicy=null;
    if(outboundOn) try{outboundPolicy=await api("/v1/admin/outbound-policy");$("#outbound-enabled").checked=Boolean(outboundPolicy.enabled);$("#outbound-approval-hours").value=outboundPolicy.approval_timeout_hours;$("#outbound-download-hours").value=outboundPolicy.download_ttl_hours;document.querySelectorAll(".outbound-class").forEach(input=>input.checked=outboundPolicy.allowed_classifications.includes(input.value));}catch{}
    let networkPolicy=null;
    try{networkPolicy=await api("/v1/admin/network-policy");$("#inbound-cidrs").value=networkPolicy.inbound_upload_cidrs.join("\n");$("#outbound-cidrs").value=networkPolicy.outbound_upload_cidrs.join("\n");}catch{}
    try{state.effectivePolicy=await api("/v1/admin/effective-policy");}catch{state.effectivePolicy=null;}
    renderPolicyRules(state.effectivePolicy);renderApprovalProviders(outboundPolicy);
    let accessPolicy=null;
    try{accessPolicy=await api("/v1/admin/access-policy");}catch{}
    renderAccessPolicy(accessPolicy);
    const summary=$("#state-summary");summary.replaceChildren();(objectStateOrder.length?objectStateOrder:Object.keys(statusNames)).forEach(key=>{const label=statusNames[key]||key;const item=document.createElement("div");item.className="state-item";const name=document.createElement("span");name.textContent=`${directionNames.inbound||"inbound"} · ${label}`;const count=document.createElement("strong");count.textContent=data.states[key]||0;item.append(name,count);summary.append(item);});(outboundStateOrder.length?outboundStateOrder:Object.keys(outboundStatusNames)).forEach(key=>{const label=outboundStatusNames[key]||key;
    const countValue=data.outbound_states?.[key]||0;if(!countValue)return;const item=document.createElement("div");item.className="state-item";const name=document.createElement("span");name.textContent=`${directionNames.outbound||"outbound"} · ${label}`;const count=document.createElement("strong");count.textContent=countValue;item.append(name,count);summary.append(item);});
    approvalUsersCache=data.users.filter(user=>!user.username.startsWith("system:")&&user.principal_type!=="service");
    const users=$("#admin-user-rows");users.replaceChildren();const roleLabels=roleMap;
data.users.filter(u=>!u.username.startsWith("system:")).forEach(user=>{
  const tr=document.createElement("tr");
  const actions=document.createElement("td");
  if(user.principal_type==="service"){
    actions.append(actionButton(user.enabled?"停用":"启用",()=>updateServiceIdentity(user.username,!user.enabled),user.enabled));
  }else{
    actions.append(actionButton("编辑",()=>{
      editing.user=user.username;
      document.getElementById("user-form-title").textContent="编辑用户 — "+user.username;
      const nameInput=document.getElementById("user-form-name");
      nameInput.value=user.username;nameInput.readOnly=true;
      const roleSelect=document.getElementById("user-form-role");
      if(!roleSelect.querySelector(`option[value="${user.role||"user"}"]`)){
        const opt=document.createElement("option");opt.value=user.role||"user";opt.textContent=user.role||"user";roleSelect.append(opt);
      }
      roleSelect.value=user.role||"user";
      const pw=document.getElementById("user-form-password");pw.value="";pw.required=false;
      updateRoleDescription(user.role||"user");
      openDrawer("user-form");
    }));
    // SSO 部署：口令只能在主机上用命令设置；持有本地口令的本机应急管理员不能在网页上停用或删除
    const emergency=state.authBackend==="oidc"&&(user.local_account===1||user.local_account===true);
    actions.append(actionButton("通知",()=>openUserNotifyDialog(user)));
    if(state.authBackend!=="oidc") actions.append(actionButton("重置密码",()=>resetUserPassword(user.username)));
    if(user.username!==state.user&&!emergency){
      actions.append(actionButton(user.enabled?"停用":"启用",()=>updateUser(user.username,{enabled:!user.enabled}),user.enabled));
          actions.append(actionButton("删除",()=>deleteUser(user.username),true));
    }
  }
  const roleCell=document.createElement("td");
  const badge=document.createElement("span");
  badge.className="badge " + ((rolePages[user.role]||[]).includes("*")?"released":user.role==="user"?"pending_scan":"");
  badge.textContent=roleLabels[user.role]||roleLabel(user.role)||user.role||"—";
  roleCell.append(badge);
  const zoneCell=document.createElement("td");
  const role=user.role||"user";
  const zoneIds=Array.isArray(user.allowed_zones)?user.allowed_zones:(()=>{try{return JSON.parse(user.allowed_zones||"[]")}catch{return []}})();
  const isPlatformAdmin=(rolePages[role]||[]).includes("*");
  zoneCell.textContent=isPlatformAdmin?"—":(zoneIds.length?zoneIds.join("、"):"不限");
  tr.append(cell(user.username),roleCell,
    cell(user.principal_type==="service"?"服务":"人员"),
    cell(user.enabled?"启用":"停用",user.enabled?"status-enabled":"status-disabled"),
    zoneCell,cell(String(user.object_count||0)),actions);
  users.append(tr);
});
    const tokenRows=$("#service-token-rows");tokenRows.replaceChildren();serviceTokens.tokens.forEach(token=>{const tr=document.createElement("tr");const status=token.revoked?"已撤销":token.expires_at<=Date.now()/1000?"已过期":"有效";const actions=document.createElement("td");if(!token.revoked&&token.expires_at>Date.now()/1000)actions.append(actionButton("撤销",()=>revokeServiceToken(token),true));else actions.textContent="—";tr.append(cell(token.label),cell(token.username),cell(`${token.zone} · ${token.permissions.join(", ")}`),cell(new Date(token.expires_at*1000).toLocaleString()),cell(token.last_used_at?new Date(token.last_used_at*1000).toLocaleString():"从未"),cell(status,status==="有效"?"status-enabled":"status-disabled"),actions);tokenRows.append(tr);});
    $("#session-policy-summary").textContent=`绝对 ${Math.floor(humanSessions.absolute_ttl_seconds/60)} 分钟 · 空闲 ${Math.floor(humanSessions.idle_ttl_seconds/60)} 分钟 · 每用户最多 ${humanSessions.max_per_user} 个`;
    const sessionRows=$("#admin-session-rows");sessionRows.replaceChildren();humanSessions.sessions.forEach(session=>{const tr=document.createElement("tr");const actions=document.createElement("td");actions.append(actionButton("撤销该用户全部会话",()=>revokeUserSessions(session.username),true));tr.append(cell(session.username),cell(session.auth_backend),cell(zoneNames[session.zone]||session.zone),cell(new Date(session.created_at*1000).toLocaleString()),cell(new Date(session.last_seen_at*1000).toLocaleString()),cell(new Date(session.expires_at*1000).toLocaleString()),actions);sessionRows.append(tr);});
    const objects=$("#admin-object-rows");objects.replaceChildren();const managedObjects=[...data.objects.map(item=>({...item,direction:"objects"})),...(data.outbound_objects||[]).map(item=>({...item,direction:"outbound"}))];managedObjects.forEach(object=>{const tr=document.createElement("tr");const status=document.createElement("td");const badge=document.createElement("span");badge.className=`badge ${object.state}`;badge.textContent=(object.direction==="outbound"?outboundStatusNames:statusNames)[object.state]||object.state;status.append(badge);const actions=document.createElement("td");if(object.state==="quarantined")actions.append(actionButton("重新扫描",()=>objectAction(object,"rescan")));if(object.direction==="outbound"&&object.state==="quarantined")actions.append(actionButton("预览",()=>showOutboundPreview(object)));const expirable=object.direction==="outbound"?["pending_scan","quarantined","pending_approval","approval_rejected","released_to_green"]:["released","quarantined","rejected"];if(expirable.includes(object.state))actions.append(actionButton("立即过期",()=>objectAction(object,"expire"),true));if(!actions.childNodes.length)actions.textContent="—";tr.append(cell(object.filename),cell(object.uploader),cell(`${object.direction==="outbound"?"外发":"入站"} · ${object.media_type}`),status,scanDetailsCell(object),cell(formatSize(object.size)),actions);objects.append(tr);});
    if(state.page==="user-mgmt","role-mgmt") void loadRoles();
    renderPendingApprovals(data.pending_approvals||[]);
    renderEvents("#admin-event-rows",(data.events||[]).slice(0,8));
    void loadAudit();   // 审计日志页按当前筛选条件取数；失败由 loadAudit 自己显示在表格里
  }catch(err){toast(err.message);}
}
function renderEvents(rowsSelector,list){const rows=$(rowsSelector);rows.replaceChildren();list.forEach(event=>{const tr=document.createElement("tr");tr.append(cell(new Date(event.timestamp*1000).toLocaleString()),cell(event.actor),cell(actionNames[event.action]||event.action),cell(auditOutcomes[event.outcome]||event.outcome),cell(zoneNames[event.source_zone]||auditPlaces[event.source_zone]||event.source_zone),cell(event.object_id?event.object_id.slice(0,8):"—"));const detail=cell("");detail.append(actionButton("查看原因 / 详情",()=>showAuditDetail(event)));tr.append(detail);rows.append(tr);});}
/* ---- 审计日志：筛选与导出（2026-12-21）----
 * 条件经 GET /v1/admin/audit 的查询串交给后端（动作、操作者、结果、区域精确匹配，起止时间是纪元秒）；导出走同一组
 * 条件的 format=csv，后端最多给 5 万条、超过就报错。动作、结果、区域的选项来自 /v1/me 的 labels，页面不写死。 */
function auditFilterValues(){
  const epoch=value=>value?Math.floor(new Date(value).getTime()/1000):"";         // datetime-local 是浏览器的本地时间
  return {action:$("#audit-filter-action")?.value||"",actor:$("#audit-filter-actor")?.value.trim()||"",
          outcome:$("#audit-filter-outcome")?.value||"",zone:$("#audit-filter-zone")?.value||"",
          since:epoch($("#audit-filter-since")?.value),until:epoch($("#audit-filter-until")?.value)};
}
function auditQueryString(extra=""){
  const params=new URLSearchParams();
  Object.entries(state.auditFilters||{}).forEach(([key,value])=>{if(value!==""&&value!=null)params.set(key,value);});
  (extra||"").split("&").filter(Boolean).forEach(pair=>params.append(pair.slice(0,pair.indexOf("=")),pair.slice(pair.indexOf("=")+1)));
  return params.toString()?`?${params.toString()}`:"";
}
function syncAuditFilterOptions(){
  const option=(label,value)=>{const node=document.createElement("option");node.value=value;node.textContent=label;return node;};
  const fill=(selector,names)=>{const select=$(selector);if(!select)return;const current=select.value;select.replaceChildren();select.append(option("全部",""));
    Object.entries(names||{}).sort((left,right)=>left[1].localeCompare(right[1],"zh")).forEach(([value,label])=>select.append(option(label,value)));select.value=current;};
  fill("#audit-filter-action",actionNames);fill("#audit-filter-outcome",auditOutcomes);fill("#audit-filter-zone",{...(zoneNames||{}),...(auditPlaces||{})});
}
async function loadAudit(){
  const rows=$("#admin-audit-rows");if(!rows)return;
  syncAuditFilterOptions();
  const count=$("#audit-count");if(count)count.textContent="加载中…";
  try{
    const data=await api(`/v1/admin/audit${auditQueryString()}`),events=data.events||[];
    renderEvents("#admin-audit-rows",events);
    const filtered=Object.values(data.filters||{}).some(value=>value!==""&&value!=null);
    if(count)count.textContent=`${events.length} 条（${filtered?"已按条件筛选":"最近的"}）；一次最多显示 ${data.limit} 条，更早的请缩小时间范围或导出`;
  }catch(err){
    rows.replaceChildren();const hint=document.createElement("tr"),td=document.createElement("td");td.colSpan=7;
    td.textContent=`审计事件加载失败：${err.message}`;hint.append(td);rows.append(hint);if(count)count.textContent="—";
  }
}
async function exportAudit(){
  const button=$("#audit-export");if(button)button.disabled=true;
  try{
    // 不走 api()：它只处理 JSON。会话是 Cookie 时靠同源请求带上，是令牌时放在 Authorization 里；入口标识与 api() 一致。
    const headers={"Accept":"text/csv"};
    if(state.token)headers.Authorization=`Bearer ${state.token}`;
    if(portal==="admin")headers["X-SFSS-Gateway-Role"]="admin";
    const response=await fetch(`/v1/admin/audit${auditQueryString("format=csv")}`,{headers,credentials:"same-origin"});
    if(!response.ok){let data={};try{data=await response.json()}catch{}throw new Error(data.error||`导出失败 (${response.status})`);}
    const url=URL.createObjectURL(await response.blob()),link=document.createElement("a");
    link.href=url;link.download=`sfss-audit-${new Date().toISOString().slice(0,19).replace(/[:T]/g,"-")}.csv`;
    document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),10000);
    toast("审计日志已导出");
  }catch(err){toast(err.message);}finally{if(button)button.disabled=false;}
}
$("#audit-filter-form")?.addEventListener("submit",event=>{event.preventDefault();state.auditFilters=auditFilterValues();void loadAudit();});
$("#audit-filter-reset")?.addEventListener("click",()=>{state.auditFilters={};$("#audit-filter-form")?.reset();syncAuditFilterOptions();void loadAudit();});
$("#audit-export")?.addEventListener("click",()=>{void exportAudit();});

/* 通道规则表（防火墙策略表风格） */
function renderPolicyRules(policy){
  // “当前生效的策略”：后端按数据库里的实际配置算出（/v1/admin/effective-policy），这里只负责显示。
  const rows=$("#policy-rules-rows"); if(!rows) return; rows.replaceChildren();
  if(!policy){ rows.append(emptyRow(9,"仅平台管理员可以查看实际生效的策略。")); return; }
  const list=values=>Array.isArray(values)&&values.length?values.join(", "):"—";
  const step=key=>(policy.steps||{})[key]||(policy.scanner_names||{})[key]||scannerNames[key]||scannerDetailNames[key]||key;
  let index=0;
  for(const [direction,channel] of Object.entries(policy.directions||{})){
    if(!channel.deployed) continue;
    index+=1; const tr=document.createElement("tr"); const approval=channel.approval;
    tr.append(cell(String(index)),zoneCell(channel.source_zone),zoneCell(channel.destination_zone),
      cell((policy.classifications||{})[channel.classification]||
        list((channel.allowed_classifications||[]).map(name=>(policy.classifications||{})[name]||name))),
      cell((channel.steps||[]).map(step).join(" → ")),
      cell(approvalRuleText(policy,channel),"wrap"),
      cell(channel.download_ttl_hours?`放行后 ${channel.download_ttl_hours} 小时`:channel.retention_label||"—"),
      cell(list(channel.upload_source_cidrs),"cidr-list"),
      cell(channel.enabled?"启用":"关闭",channel.enabled?"status-enabled":"status-disabled"));
    rows.append(tr);
  }
  const updated=$("#policy-updated");
  if(updated) updated.textContent=policy.generated_at?`按实际配置生成于 ${new Date(policy.generated_at*1000).toLocaleTimeString()}`:"";
}
/* ---- 访问来源（只读）：管理台、统一入口与各门户的来源网段，记录在数据库里，只能在服务器上以 root 执行命令修改 ---- */
/* 各行的名称来自接口下发的 labels.access_policy。“导向”只决定统一入口把访客送到哪个门户；“允许打开”决定哪些来源能打开门户本身。 */
function renderAccessPolicy(policy){
  const rows=$("#access-policy-rows"), source=$("#access-policy-source"); if(!rows) return;
  rows.replaceChildren();
  if(!policy){ if(source) source.textContent="仅平台管理员可见"; rows.append(emptyRow(2,"仅平台管理员可以查看访问来源。")); return; }
  if(source) source.textContent=policy.recorded===true?"保存在数据库":"尚未写入数据库，当前使用部署时的初始值";
  const words=(state.labels&&state.labels.access_policy)||{};
  const list=values=>Array.isArray(values)&&values.length?values.join(", "):"—";
  const portal=networks=>list(networks)==="—"?(words.unrestricted||"—"):list(networks);   // 门户名单为空 = 不限制
  const add=(entry,networks,render=list)=>{const tr=document.createElement("tr");tr.append(cell(entry),cell(render(networks)));rows.append(tr);};
  add(words.management||"",policy.management_source_cidrs);
  if((policy.landing_green_cidrs||[]).length||(policy.landing_red_cidrs||[]).length){
    add(words.landing_green||"",policy.landing_green_cidrs);
    add(words.landing_red||"",policy.landing_red_cidrs);
  }
  // 门户名单由区域网关执行；两个都为空时没有任何门户被限制，这一段不显示
  if((policy.green_portal_cidrs||[]).length||(policy.red_portal_cidrs||[]).length){
    add(words.green_portal||"",policy.green_portal_cidrs,portal);
    add(words.red_portal||"",policy.red_portal_cidrs,portal);
  }
}
function zoneCell(zoneId){const td=document.createElement("td");const chip=document.createElement("span");chip.className=`zone ${zoneId}`;chip.textContent=zoneNames[zoneId]||zoneId;td.append(chip);return td;}
function actionButton(label,handler,danger=false){const button=document.createElement("button");button.type="button";button.className=`secondary small-action${danger?" danger":""}`;button.textContent=label;button.onclick=handler;return button;}
let clamavUpdateTimer=null;
async function loadClamavDatabase(){
  clearTimeout(clamavUpdateTimer);clamavUpdateTimer=null;
  try{
    const data=await api("/v1/admin/clamav");renderClamavDatabase(data);
    if(data.update?.status==="running")clamavUpdateTimer=setTimeout(()=>{
      if(!document.hidden&&state.page==="monitor-scanners"&&state.globalAdmin)void loadClamavDatabase();
    },5000);
  }catch(err){$("#clamav-update-status").textContent=`查询失败：${err.message}`;$("#clamav-database-update").disabled=true;}
}
function renderClamavDatabase(data){
  const version=data.version||{},update=data.update||{};
  $("#clamav-database-version").textContent=version.status==="ok"?
    `扫描引擎：${version.engine_version}；当前已加载病毒库：${version.database_version}；库日期：${version.database_date}`:
    `版本查询失败：${version.detail||"ClamAV 不可用"}`;
  const labels={idle:"尚未执行手动更新",running:"正在检查并更新病毒库…",succeeded:"更新检查完成",failed:"更新失败"};
  const finished=update.finished_at?`；结束时间：${new Date(update.finished_at*1000).toLocaleString()}`:"";
  $("#clamav-update-status").textContent=update.available?
    `${labels[update.status]||update.status||"尚未执行手动更新"}${finished}${update.error?`；原因：${update.error}`:""}${update.status==="succeeded"?"；扫描器可能需要短暂时间加载新库，请刷新版本确认。":""}`:
    `手动更新不可用：${update.error||"未配置病毒库更新服务"}`;
  $("#clamav-update-log").textContent=update.log||"暂无更新日志";
  $("#clamav-database-update").disabled=!update.available||update.status==="running";
  $("#clamav-database-upload").disabled=!update.available||update.status==="running";
  if(state.virusScanning===false){
    // 病毒扫描已关闭（部署允许、管理员主动关闭）：如实说明，更新病毒库没有意义。
    $("#clamav-update-status").textContent=(((state.labels||{}).virus_scanning)||{}).scanner_status||"";
    $("#clamav-update-log").textContent="";
    $("#clamav-database-update").disabled=true;
    $("#clamav-database-upload").disabled=true;
  }
}
$("#clamav-version-refresh").onclick=()=>loadClamavDatabase();
$("#clamav-database-update").onclick=async()=>{
  $("#clamav-database-update").disabled=true;
  try{renderClamavDatabase(await api("/v1/admin/clamav",{method:"POST",json:{}}));await loadClamavDatabase();}
  catch(err){$("#clamav-update-status").textContent=`启动更新失败：${err.message}`;$("#clamav-database-update").disabled=false;}
};

$("#clamav-database-file").onchange=()=>{
  const file=$("#clamav-database-file").files[0];
  if(file&&["main.cvd","daily.cvd","bytecode.cvd"].includes(file.name.toLowerCase()))$("#clamav-database-kind").value=file.name.toLowerCase();
};
$("#clamav-database-upload-form").onsubmit=async event=>{
  event.preventDefault();const file=$("#clamav-database-file").files[0];if(!file)return;
  if(!file.name.toLowerCase().endsWith(".cvd")||file.size>512*1024*1024){$("#clamav-upload-status").textContent="请选择不超过 512 MiB 的官方签名 .cvd 病毒库文件。";return;}
  const button=$("#clamav-database-upload");button.disabled=true;$("#clamav-upload-status").textContent="正在上传并验证病毒库…";
  try{
    const response=await api("/v1/admin/clamav/database",{method:"POST",headers:{"Content-Type":"application/octet-stream","X-Database-Name":$("#clamav-database-kind").value},body:file});
    renderClamavDatabase(response);$("#clamav-upload-status").textContent="病毒库上传完成，验证与安装结果见更新状态。";
    await loadClamavDatabase();
  }catch(err){$("#clamav-upload-status").textContent=`上传更新失败：${err.message}`;await loadClamavDatabase();}
};

function configureClamavLimit(config){
  const input=$("#config-clam-max-files");input.disabled=!config.clamav_policy_available;
  input.value=config.clamav_max_files??"";
  $("#config-clam-max-files-current").textContent=config.clamav_policy_available?
    `当前部署配置：${config.clamav_max_files_current}；${config.clamav_restart_required?`待生效：${config.clamav_max_files}。`:""}修改此项需离线应用配置并重启 ClamAV。`:
    "未提供扫描器配置文件，当前部署不能在此修改文件数上限。";
}

function configureScannerSelector(config){
  const select=$("#config-scanners");
  const production=config.environment==="production";
  // 部署是否允许关闭病毒扫描由后端下发（GET /v1/admin/config 的 allow_clamav_disable，来自封存的应答配置）。
  const mayDisable=config.allow_clamav_disable===true||config.allow_clamav_disable===1;
  const wording=(state.labels&&state.labels.virus_scanning)||{};
  const current=config.scanners.split(",").map(s=>s.trim()).filter(Boolean).sort().join(",");
  for(const option of select.options){
    const names=option.value.split(",");
    // 生产模式：不得含 mock；去掉 ClamAV（即关闭病毒扫描）只有在部署明确允许时才可选。
    option.disabled=production&&(names.includes("mock")||(!names.includes("clamav")&&!mayDisable));
    option.hidden=option.disabled;
    // 生产模式下“只留 YARA”就是关闭病毒扫描：选项文字直接说明后果，用接口下发的说法。
    if(option.value==="yara"&&production&&mayDisable&&wording.option)option.textContent=wording.option;
    if(names.sort().join(",")===current)select.value=option.value;
  }
  const note=$("#config-scanners-note");
  if(note)note.textContent=production&&mayDisable?(wording.option_hint||""):"";
}

$("#security-config-form")?.addEventListener("submit",async event=>{event.preventDefault();try{const result=await api("/v1/admin/config",{method:"PUT",json:{retention_hours:Number($("#config-retention").value),max_upload_mb:Number($("#config-upload").value),multipart_chunk_mb:Number($("#config-chunk").value),upload_session_hours:Number($("#config-upload-session").value),max_active_uploads_per_user:Number($("#config-active-uploads").value),max_staged_gb_per_user:Number($("#config-staged-gb").value),min_free_gb:Number($("#config-min-free-gb").value),scanners:$("#config-scanners").value,...(!$("#config-clam-max-files").disabled?{clamav_max_files:Number($("#config-clam-max-files").value)}:{}),clamav_host:$("#config-clam-host").value,clamav_port:Number($("#config-clam-port").value),yara_rules:$("#config-yara").value}});const message=result.clamav_restart_required?
  "文件数上限已保存为待生效；需停机执行 fingerprint（应用上限）、preflight，再启动。此项需要重启 ClamAV。" :
  result.restart_required?"生产配置已暂存，数据面已关闭；需停机完成指纹、预检并启动。未修改 ClamAV 文件数上限。":"应用配置已保存并生效；ClamAV 文件数上限未变更。";
  $("#security-config-status").textContent=message;toast(message);await loadAdmin();}catch(err){toast(err.message);}});
$("#service-identity-form")?.addEventListener("submit",async event=>{event.preventDefault();try{await api("/v1/admin/service-identities",{method:"POST",json:{username:$("#service-identity-user").value}});event.target.reset();toast("非交互服务身份已创建");await loadAdmin();}catch(err){toast(err.message);}});
async function updateServiceIdentity(username,enabled){try{await api(`/v1/admin/service-identities/${encodeURIComponent(username)}`,{method:"PUT",json:{enabled}});toast("服务身份状态已更新");await loadAdmin();}catch(err){toast(err.message);}}
$("#service-token-form")?.addEventListener("submit",async event=>{event.preventDefault();const permissions=[...document.querySelectorAll(".service-token-permission:checked")].map(input=>input.value);try{const result=await api("/v1/admin/service-tokens",{method:"POST",json:{label:$("#service-token-label").value,username:$("#service-token-user").value,zone:$("#service-token-zone").value,permissions,expires_hours:Number($("#service-token-hours").value)}});window.prompt("服务令牌仅显示一次，请立即复制到目标区域的秘密管理器：",result.token);event.target.reset();$("#service-token-hours").value=$("#service-token-hours").max;toast("服务令牌已签发");await loadAdmin();}catch(err){toast(err.message);}});
async function revokeServiceToken(token){if(!window.confirm(`撤销服务令牌“${token.label}”？`))return;try{await api(`/v1/admin/service-tokens/${token.id}`,{method:"DELETE"});toast("服务令牌已撤销");await loadAdmin();}catch(err){toast(err.message);}}
async function resetUserPassword(username){const password=window.prompt(`为 ${username} 设置新密码（至少 8 位）`);if(!password)return;try{await api(`/v1/admin/users/${encodeURIComponent(username)}`,{method:"PUT",json:{password}});toast("密码已重置");}catch(err){toast(err.message);}}
async function updateUser(username,changes){try{await api(`/v1/admin/users/${encodeURIComponent(username)}`,{method:"PUT",json:changes});toast("账号配置已更新");await loadAdmin();}catch(err){toast(err.message);}}
async function updateApprover(username,approver){try{await api(`/v1/admin/users/${encodeURIComponent(username)}/approver`,{method:"PUT",json:{approver}});toast(approver?"已授予平台审批员身份":"已取消平台审批员身份");await loadAdmin();}catch(err){toast(err.message);}}
$("#outbound-policy-form")?.addEventListener("submit",async event=>{event.preventDefault();const allowed=[...document.querySelectorAll(".outbound-class:checked")].map(input=>input.value);try{await api("/v1/admin/outbound-policy",{method:"PUT",json:{enabled:$("#outbound-enabled").checked,approval_provider:$("#outbound-provider").value,approval_timeout_hours:Number($("#outbound-approval-hours").value),download_ttl_hours:Number($("#outbound-download-hours").value),allowed_classifications:allowed}});toast("外发通道策略已保存");await loadAdmin();}catch(err){toast(err.message);}});
$("#dashboard-audit-more")?.addEventListener("click",()=>{ void showPage("governance-audit"); });
$("#network-policy-form")?.addEventListener("submit",async event=>{event.preventDefault();try{await api("/v1/admin/network-policy",{method:"PUT",json:{inbound_upload_cidrs:cidrLines("#inbound-cidrs"),outbound_upload_cidrs:cidrLines("#outbound-cidrs")}});toast("来源 IP 策略已保存");await loadAdmin();}catch(err){toast(err.message);}});
function cidrLines(selector){return $(selector).value.split(/[\n,]/).map(value=>value.trim()).filter(Boolean);}
async function revokeUserSessions(username){if(!window.confirm(`撤销 ${username} 的全部人工会话？该用户必须重新登录。`))return;try{await api(`/v1/admin/users/${encodeURIComponent(username)}/revoke-sessions`,{method:"POST",json:{confirmation:username}});if(username===state.user){logout();return;}toast("该用户的人工会话已全部撤销");await loadAdmin();}catch(err){toast(err.message);}}
$("#revoke-all-sessions").onclick=async()=>{const phrase=window.prompt("紧急操作会让所有人员立即重新登录。请输入：REVOKE ALL HUMAN SESSIONS");if(phrase!=="REVOKE ALL HUMAN SESSIONS")return;try{await api("/v1/admin/sessions/revoke-all",{method:"POST",json:{confirmation:phrase}});logout();}catch(err){toast(err.message);}};
async function objectAction(object,action){if(action==="expire"&&!window.confirm(`让文件“${object.filename}”立即过期？`))return;try{await api(`/v1/admin/${object.direction||"objects"}/${object.id}/${action}`,{method:"POST"});toast(action==="rescan"?"重新扫描已提交":"对象已过期");await loadAdmin();}catch(err){toast(err.message);}}

function formatScanDetail(raw){
  let results=[];try{results=typeof raw==="string"?JSON.parse(raw):(raw||[])}catch{return String(raw||"—")}
  if(!Array.isArray(results)||!results.length)return "暂无扫描记录";
  results=results.filter(r=>r&&typeof r==="object");
  return results.map(r=>`${scannerDetailNames[r.scanner]||r.scanner}：${r.status==="clean"?"通过":r.status==="infected"?"命中拦截规则":r.status==="error"?"扫描或策略异常":r.status}${r.detail?`（${r.detail}）`:""}`).join("\n");
}
function scanReason(object){
  let details=[];try{details=typeof object.scan_detail==="string"?JSON.parse(object.scan_detail):(object.scan_detail||[])}catch{}
  if(!Array.isArray(details))details=[];
  details=details.filter(r=>r&&typeof r==="object"&&r.status!=="clean");
  // Older records did not persist the type-policy verdict.
  if(object.type_conflict&&!details.some(r=>r.scanner==="type-policy"))details.push({scanner:"type-policy",status:"error",detail:"文件扩展名与实际内容类型不一致"});
  if(object.direction!=="outbound"&&object.type_known===0&&!details.some(r=>r.scanner==="type-policy"))details.push({scanner:"type-policy",status:"error",detail:"无法识别文件内容类型"});
  return details.length?formatScanDetail(details):"未记录明确原因，请查看扫描详情或联系管理员";
}
async function cancelScan(object){
  if(!window.confirm(`停止“${object.filename}”的扫描？文件将进入隔离区，需要管理员重新扫描。`))return;
  try{
    await api(`/v1/${object.direction==="outbound"?"outbound":"objects"}/${object.id}/cancel-scan`,{method:"POST"});
    toast("已请求停止扫描");
  }catch(err){toast(err.message);}
}
function scanDetailsCell(object){
  const td=document.createElement("td");
  td.className="scan-details-cell";
  appendScanReason(td,object);
  return td;
}
function appendScanReason(cell,object){
  if(["pending_scan","scanning"].includes(object.state)){
    cell.classList.add("active-scan");
    if(object.state==="pending_scan"){
      cell.textContent="等待扫描任务开始";
      cell.append(actionButton("停止扫描",()=>cancelScan(object),true));return;
    }
    if(object.cancel_requested){cell.textContent="正在停止扫描…";return;}
    let entries;
    try{entries=typeof object.scan_detail==="string"?JSON.parse(object.scan_detail):object.scan_detail;}catch{}
    const stage=Array.isArray(entries)&&entries.find(r=>r?.status==="running");
    const seconds=Math.max(0,Math.floor(Date.now()/1000)-(stage?.started_at||object.updated_at));
    const elapsed=seconds>=60?`${Math.floor(seconds/60)} 分 ${seconds%60} 秒`:`${seconds} 秒`;
    const label=stage?(stage.scanner==="finalizing"?"正在汇总扫描结果":`正在执行${scannerDetailNames[stage.scanner]||stage.scanner}`):"正在扫描（尚无阶段数据）";
    cell.textContent=`${label} · 本阶段 ${elapsed}`;
    const bar=document.createElement("progress");
    bar.setAttribute("aria-label","扫描器完成进度");
    if(stage&&stage.total>0){
      bar.max=stage.total;bar.value=stage.completed;
      cell.append(document.createTextNode(` · 已完成 ${stage.completed}/${stage.total} 项`));
    }
    cell.append(bar);
    if(stage?.cancellable)cell.append(actionButton("停止扫描",()=>cancelScan(object),true));
    return;
  }
  const blocked=["quarantined","rejected"].includes(object.state);
  if(blocked){
    const reason=document.createElement("div");reason.className="scan-reason";reason.textContent=scanReason(object);cell.append(reason);
  }
  cell.append(actionButton("扫描详情",()=>openEvidenceDialog("文件扫描详情",[
    `文件：${object.filename}`,`对象：${object.id}`,`状态：${(object.direction==="outbound"?outboundStatusNames:statusNames)[object.state]||object.state}`,
    `更新时间：${new Date(object.updated_at*1000).toLocaleString()}`,
    object.scan_detail?formatScanDetail(object.scan_detail):blocked?scanReason(object):"暂无扫描记录"
  ])));
}
function showAuditDetail(event){
  let detail=event.details;try{if(typeof detail==="string")detail=JSON.parse(detail)}catch{}
  const results=detail&&typeof detail==="object"?(detail.scan_detail||detail.results):null;
  openEvidenceDialog("审计事件详情",[`对象：${event.object_id||"—"}`,`动作：${event.action}`,`结果：${event.outcome}`,
    results?formatScanDetail(results):"",typeof detail==="string"?detail:JSON.stringify(detail||{},null,2)]);
}

function openEvidenceDialog(title,lines,previewText){
  document.querySelectorAll("dialog.report-dialog").forEach(existing=>existing.remove());
  const dialog=document.createElement("dialog");dialog.className="report-dialog";
  const heading=document.createElement("h3");heading.textContent=title;
  const meta=document.createElement("p");meta.className="report-body";meta.textContent=lines.join("\n");
  dialog.append(heading,meta);
  if(previewText!==undefined){
    const sub=document.createElement("h4");sub.textContent="内容预览（有界证据，非完整文件）";
    const pre=document.createElement("pre");pre.className="report-preview";pre.textContent=previewText||"（无内容）";
    dialog.append(sub,pre);
  }
  const actions=document.createElement("div");actions.className="report-actions";
  const close=document.createElement("button");close.type="button";close.className="secondary";close.textContent="关闭";
  close.onclick=()=>dialog.close();actions.append(close);dialog.append(actions);
  dialog.addEventListener("close",()=>dialog.remove());
  document.body.append(dialog);dialog.showModal();
  return dialog;
}
/* 待办里的“证据”：类型、哈希、扫描结论、用途，以及文件的类型与结构摘要（GET …/evidence，按需读取——要读隔离区里的文件，
   所以不放进待办列表）。摘要只有“形状”：不含正文、单元格或十六进制转储。 */
function showApprovalEvidence(transfer){
  const commitment=transfer.expected_sha256===undefined?"":transfer.expected_sha256===transfer.sha256?"已核验：上传者声明的哈希与最终文件一致":transfer.expected_sha256?"不一致：最终文件与上传时声明不同！":"未声明：上传者未承诺文件哈希";
  const structureLine=`文件结构：${transfer.reference ? `${transfer.reference} · ` : ""}读取中…`;
  const dialog=openEvidenceDialog("外发审批证据",[
    `文件：${transfer.filename}`,
    `申请人：${transfer.uploader}`,
    `大小：${formatSize(transfer.size)}`,
    `SHA-256：${transfer.sha256}`,
    `类型：${transfer.media_type}${transfer.type_conflict?"（扩展名与内容冲突！）":""}`,
    `分类：${transfer.classification||"未分类"}`,
    `外发用途：${transfer.purpose||"（未填写）"}`,
    commitment?`哈希承诺：${commitment}`:"",
    `审批截止：${transfer.approval_expires_at?new Date(transfer.approval_expires_at*1000).toLocaleString():"—"}`,
    "",
    formatScanDetail(transfer.scan_detail),
    "",
    structureLine,
  ].filter(Boolean));
  const lines=dialog.children[1].textContent.split("\n");
  api(`/v1/approvals/pending/${transfer.id}/evidence`).then(evidence=>{
    lines[lines.length-1]=`文件结构：${evidence.file_type}`+((evidence.facts||[]).length?`\n${(evidence.facts||[]).map(fact=>`· ${fact}`).join("\n")}`:"")
      +((evidence.sensitive||[]).length?`\n敏感内容：${evidence.sensitive.join("；")}`:"");   // 敏感内容检查的结果：只有类别、次数、行号
    dialog.children[1].textContent=lines.join("\n");
  }).catch(()=>{ lines[lines.length-1]="文件结构：暂时读不到"; dialog.children[1].textContent=lines.join("\n"); });
}
async function showOutboundPreview(transfer){
  try{
    const preview=await api(`/v1/admin/outbound/${transfer.id}/preview`);
    const kindNames={text:"文本前 4 KiB",gds:"GDSII 结构摘要",fpga:"FPGA 位流元数据",hex:"前 512 字节十六进制"};
    const commitment=preview.hash_commitment==="matched"?"已核验：声明哈希与文件一致":preview.hash_commitment==="mismatch"?"不一致：最终文件与声明不同！":"未声明哈希";
    openEvidenceDialog(`内容预览 · ${transfer.filename}`,[
      `状态：${outboundStatusNames[preview.state]||preview.state} · 分类：${preview.classification||"未分类"}`,
      `SHA-256：${preview.sha256}`,
      `外发用途：${preview.purpose||"（未填写）"}`,
      `哈希承诺：${commitment}`,
      "",
      `扫描结论：`,
      formatScanDetail(preview.scan_detail),
      `—— 预览形态：${kindNames[preview.kind]||preview.kind} ——`,
    ],preview.preview);
  }catch(err){toast(err.message);}
}

async function sha256Hex(blob){const bytes=await blob.arrayBuffer();const digest=await crypto.subtle.digest("SHA-256",bytes);return [...new Uint8Array(digest)].map(value=>value.toString(16).padStart(2,"0")).join("");}
async function multipartUpload(file,direction,progress,purpose,supersedes=null){
  const key=`sfss-upload:${direction}:${state.user}:${file.name}:${file.size}:${file.lastModified}`;const zoneHeaders={"X-SFSS-Zone":direction==="inbound"?"green":"red"};let session;
  const saved=localStorage.getItem(key);
  if(saved){try{session=await api(`/v1/uploads/${saved}`,{headers:zoneHeaders});if(session.state!=="uploading")throw new Error("closed");}catch{localStorage.removeItem(key);session=null;}}
  if(!session){const payload={direction,filename:file.name,total_size:file.size};if(direction==="outbound"&&purpose)payload.purpose=purpose;if(direction==="outbound"&&supersedes)payload.supersedes=supersedes;session=await api("/v1/uploads",{method:"POST",headers:zoneHeaders,json:payload});localStorage.setItem(key,session.id);}
  const completed=new Set((session.parts||[]).map(part=>part.part_number));let next=1;let uploaded=session.received_bytes||0;progress(uploaded,file.size);
  async function worker(){while(true){const number=next++;if(number>session.part_count)return;if(completed.has(number))continue;const start=(number-1)*session.chunk_size;const part=file.slice(start,Math.min(file.size,start+session.chunk_size));const hash=await sha256Hex(part);await api(`/v1/uploads/${session.id}/parts/${number}`,{method:"PUT",body:part,headers:{...zoneHeaders,"Content-Type":"application/octet-stream","X-Part-SHA256":hash}});uploaded+=part.size;progress(uploaded,file.size);}}
  await Promise.all(Array.from({length:Math.min(4,session.part_count)},()=>worker()));
  const record=await api(`/v1/uploads/${session.id}/complete`,{method:"POST",headers:zoneHeaders});localStorage.removeItem(key);return record;
}
function uploadProgress(button,prefix){return(done,total)=>{const percent=Math.floor(done*100/total);button.textContent=`${prefix} ${percent}%`;};}
$("#upload-form")?.addEventListener("submit",async event=>{event.preventDefault();const file=$("#file-input").files[0];if(!file)return;const button=event.submitter||event.target.querySelector("button");button.disabled=true;try{$("#upload-result").textContent="正在上传…";toast("正在分片上传至隔离区…");await multipartUpload(file,"inbound",uploadProgress(button,"上传中"));event.target.reset();$("#upload-result").textContent="上传完成，扫描任务已提交。结果和原因会显示在下方文件列表。";toast("上传完成，扫描任务已提交");await loadObjects();}catch(err){$("#upload-result").textContent=`上传失败：${err.message}。可重新选择同一文件继续。`;toast(`${err.message}，可重新选择同一文件继续`);}finally{button.disabled=false;button.textContent="上传并扫描";}});
$("#outbound-upload-form")?.addEventListener("submit",async event=>{event.preventDefault();const file=$("#outbound-file").files[0];if(!file)return;const purpose=($("#outbound-purpose").value||"").trim();if(!purpose){toast("请填写外发用途，审批员将据此判断");return;}const button=event.submitter||event.target.querySelector("button");button.disabled=true;try{$("#outbound-upload-result").textContent="正在上传…";toast("正在从红区分片上传…");const supersedes=$("#outbound-supersedes")?.value||null;
    await multipartUpload(file,"outbound",uploadProgress(button,"上传中"),purpose,supersedes);event.target.reset();cancelResubmit();$("#outbound-upload-result").textContent="外发申请已提交，结果和原因会显示在下方列表。";toast("外发申请已提交");await loadOutbound();}catch(err){$("#outbound-upload-result").textContent=`上传失败：${err.message}。可重新选择同一文件继续。`;toast(`${err.message}，可重新选择同一文件继续`);}finally{button.disabled=false;button.textContent="上传并发起审批";}});

async function loadOutbound(append=false){
  if(state.outboundLoading){if(!append)state.outboundRefreshPending=true;return;}
  const cursor=append?state.outboundCursor:null;
  if(append&&!cursor)return;
  state.outboundLoading=true;
  const generation=state.sessionGeneration;
  try{if(!append){state.outboundCursor=null;state.outboundCount=0;$("#outbound-rows").replaceChildren();}const query=new URLSearchParams({limit:"100"});if(cursor)query.set("cursor",cursor);const data=await api(`/v1/outbound?${query}`);const rows=$("#outbound-rows");
  if(generation!==state.sessionGeneration)return;
  data.transfers.filter(transfer=>portal!=="green"||transfer.state==="released_to_green").forEach(transfer=>{
    const tr=document.createElement("tr");const file=document.createElement("td");file.className="file-cell";
    const strong=document.createElement("strong");strong.textContent=transfer.filename;
    const links=transfer.links||{};
    const small=document.createElement("small");small.textContent=transfer.sha256.slice(0,12)+"…"
      +(links.supersedes?" · 修改后重新提交的申请":links.superseded_by?" · 已有重新提交的申请":"");file.append(strong,small);
    const status=document.createElement("td");const badge=document.createElement("span");badge.className=`badge ${transfer.state}`;badge.textContent=outboundStatusNames[transfer.state]||transfer.state;status.append(badge);
    const progress=approvalProgress(transfer);
    if(progress){const note=document.createElement("small");note.className="approval-progress";note.textContent=progress;status.append(note);}
    const actions=document.createElement("td");
    // 平台内审批流程：当前级别的指定审批人才能批准或拒绝（名单来自接口的 approval.approvers，在所在门户即可处理）；
    // 旧的本地审批仍只由角色审批员在开发控制台或管理台处理（后端对区域门户的本地审批决定返回 403）。
    const canDecide=transfer.state==="pending_approval"&&portal!=="green"&&(
      transfer.approval?(transfer.approval.approvers||[]).includes(state.user)
      :(portal==="combined"||portal==="admin")&&(state.approver||state.globalAdmin));
    if(canDecide){actions.append(actionButton("批准",()=>openDecisionDialog(transfer,true)));actions.append(actionButton("拒绝",()=>openDecisionDialog(transfer,false),true));}
    if(transfer.approval)actions.append(actionButton("审批记录",()=>showApprovalHistory(transfer)));
    if(transfer.resubmittable&&transfer.uploader===state.user&&portal!=="green")actions.append(actionButton("修改后重新提交",()=>startResubmit(transfer)));
    if(portal!=="red"&&transfer.state==="released_to_green"&&transfer.uploader===state.user)actions.append(actionButton("绿区下载",()=>downloadOutbound(transfer)));
    if(!actions.childNodes.length)actions.textContent="—";
    const expiry=transfer.download_expires_at||transfer.approval_expires_at;
    tr.append(file,cell(transfer.classification||"—"),status,scanDetailsCell({...transfer,direction:"outbound"}),cell(transfer.approval_actor||"—"),cell(expiry?new Date(expiry*1000).toLocaleString():"—"),actions);rows.append(tr);});
  state.outboundCount+=data.transfers.length;state.outboundCursor=data.next_cursor||null;$("#outbound-page-status").textContent=`已显示 ${state.outboundCount} 条`;$("#outbound-load-more").hidden=!state.outboundCursor;
  }catch(err){toast(err.message);}finally{state.outboundLoading=false;if(state.outboundRefreshPending){state.outboundRefreshPending=false;void loadOutbound();}}
}
$("#outbound-load-more").onclick=()=>loadOutbound(true);

function formatSize(bytes){if(bytes<1024)return `${bytes} B`;if(bytes<1048576)return `${(bytes/1024).toFixed(1)} KB`;return `${(bytes/1048576).toFixed(1)} MB`;}
function cell(text,className){const td=document.createElement("td");td.textContent=text;if(className)td.className=className;return td;}
async function loadObjects(append=false){ if(state.objectLoading){if(!append)state.objectRefreshPending=true;return;}const cursor=append?state.objectCursor:null;if(append&&!cursor)return;state.objectLoading=true;const generation=state.sessionGeneration;try{if(!append){state.objectCursor=null;state.objectCount=0;$("#object-rows").replaceChildren();}const query=new URLSearchParams({limit:"100"});if(cursor)query.set("cursor",cursor);const data=await api(`/v1/objects?${query}`);if(generation!==state.sessionGeneration)return;const visible=data.objects.filter(obj=>portal!=="red"||obj.state==="released");state.objectCount+=visible.length;$("#object-count").textContent=`${state.objectCount} 个对象`;$("#object-page-status").textContent=`已显示 ${state.objectCount} 个`;state.objectCursor=data.next_cursor||null;$("#objects-load-more").hidden=!state.objectCursor;const rows=$("#object-rows");visible.forEach(obj=>{const tr=document.createElement("tr");const fileTd=document.createElement("td");fileTd.className="file-cell";const strong=document.createElement("strong");strong.textContent=obj.filename;const small=document.createElement("small");small.textContent=new Date(obj.created_at*1000).toLocaleString();fileTd.append(strong,small);tr.append(fileTd,cell(obj.media_type),cell(obj.sha256.slice(0,12)+"…","hash"));const statusTd=document.createElement("td");const badge=document.createElement("span");badge.className=`badge ${obj.state}`;badge.textContent=statusNames[obj.state]||obj.state;statusTd.append(badge);tr.append(statusTd,scanDetailsCell(obj),cell(formatSize(obj.size)));const action=document.createElement("td");if(portal!=="green"&&obj.state==="released"){const button=document.createElement("button");button.className="secondary download";button.textContent="红区下载";button.onclick=()=>downloadObject(obj);action.append(button);}else action.textContent="—";tr.append(action);rows.append(tr);});}catch(err){toast(err.message);}finally{state.objectLoading=false;if(state.objectRefreshPending){state.objectRefreshPending=false;void loadObjects();}}}
$("#objects-load-more").onclick=()=>loadObjects(true);
function adminTransferGuard(){ if(state.rolePermissions&&!state.rolePermissions.can_transfer){toast("当前角色无文件传输权限");return true;} return false; }
async function downloadObject(obj){if(adminTransferGuard())return;try{await downloadFile(`/v1/objects/${obj.id}/download`,obj,"red");toast("红区下载完成");}catch(err){if(err.name!=="AbortError")toast(err.message);}}
async function downloadOutbound(transfer){if(adminTransferGuard())return;try{await downloadFile(`/v1/outbound/${transfer.id}/download`,transfer,"green");toast("绿区下载完成");}catch(err){if(err.name!=="AbortError")toast(err.message);}}

(async()=>{
  // 恢复会话:若 sessionStorage 里的会话属于其他门户,自动跳转过去而不是报错
  if(state.token){
    const entrance=await findSessionEntrance();
    if(entrance && entrance!=="development" && portal!=="combined" && entrance!==portal){
      toast(`当前会话属于${entrance==="admin"?"管理员后台":zoneNames[entrance]+"门户"},正在跳转`);
      location.replace(entrance==="admin"?"/admin":`/${entrance}`); return;
    }
  }
  try{const me=await api("/v1/me");state.cookieSession=!state.token;state.user=me.username;applyAuthBackend(me.auth_backend);state.globalAdmin=me.global_admin;state.approver=Boolean(me.approver);state.approvalApprover=Boolean(me.approval_approver);state.deploymentMode=me.deployment_mode||"combined";
    if(me.role_permissions){var _rp=me.role_permissions;
      state.rolePermissions={admin_pages:_rp.admin_pages||[],capabilities:_rp.capabilities||[],
        can_approve:Boolean(_rp.can_approve),
        can_transfer:_rp.can_transfer===1||_rp.can_transfer===true};}
    state.userRole=me.role||"user";applyServerDirectory(me);showApp();await loadHealth();await renderConsole();}catch{showLogin();}
})();

// ---- 编辑状态（区分新增 vs 更新） ----
const editing = { container: null, zone: null, policy: null, wecom: null };
function resetEditing(id) {
  editing[id] = null;
  const form = document.getElementById(id + "-form");
  if (!form) return;
  form.querySelectorAll("input,select,textarea").forEach(el => { el.readOnly = false; });
}

// ---- 抽屉面板通用开合 ----
function openDrawer(id){
  const el=document.getElementById(id); if(!el) return;
  el.classList.add("open");
  const overlay=document.createElement("div");
  overlay.className="xt-drawer-overlay"; overlay.id=id+"-overlay";
  overlay.onclick=()=>closeDrawer(id);
  document.body.append(overlay);
  requestAnimationFrame(()=>{ overlay.style.opacity="1"; });
}
function closeDrawer(id){
  const el=document.getElementById(id); if(el) el.classList.remove("open");
  const ov=document.getElementById(id+"-overlay"); if(ov) ov.remove();
}
document.addEventListener("keydown",e=>{
  if(e.key==="Escape") document.querySelectorAll(".xt-drawer.open").forEach(d=>closeDrawer(d.id));
});

// ---- F6/F7/F8：区域管理 / 通道策略 / 企微工作流 ----
async function loadZoneMgmt(){
  const [containers,zones]=await Promise.all([api("/v1/admin/zone-containers"),api("/v1/admin/managed-zones")]);
  const cRows=$("#container-rows");cRows.replaceChildren();
  if(!containers.containers.length)cRows.append(emptyRow(5,"暂无手工注册的容器。此列表不显示 Docker 运行状态。"));
  (containers.containers||[]).forEach(c=>{const tr=document.createElement("tr");
    const del=document.createElement("td");
    del.append(actionButton("编辑",()=>{
      editing.container=c.name;
      $("#container-name").value=c.name; $("#container-name").readOnly=true;
      $("#container-interface").value=c.physical_interface;
      $("#container-subnet").value=c.subnet||"";
      $("#container-address").value=c.gateway_address||"";
      openDrawer("container-form");
    }));
    del.append(actionButton("删除",async()=>{if(!confirm(`删除容器 ${c.name}？`))return;
      try{await api(`/v1/admin/zone-containers/${c.name}`,{method:"DELETE"});toast("已删除");await loadZoneMgmt();}catch(e){toast(e.message);}},true));
    tr.append(cell(c.name),cell(c.physical_interface),cell(c.subnet||"—"),cell(c.gateway_address||"—"),del);cRows.append(tr);});
  const zRows=$("#zone-mgmt-rows");zRows.replaceChildren();
  if(!zones.zones.length)zRows.append(emptyRow(8,"暂无手工托管的区域。当前有效区域来自部署清单。"));
  const managedData=new Set(zones.zones.filter(z=>z.kind==="data"&&z.enabled).map(z=>z.id));
  renderEffectiveZones(); renderRoleMatrix();
  (zones.zones||[]).forEach(z=>{const tr=document.createElement("tr");const del=document.createElement("td");
    del.append(actionButton("编辑",()=>{
      editing.zone=z.id;
      $("#zone-id").value=z.id; $("#zone-id").readOnly=true;
      $("#zone-display-name").value=z.display_name;
      $("#zone-kind").value=z.kind;
      $("#zone-gateway-cn").value=z.gateway_cn;
      $("#zone-container").value=z.container_name;
      document.querySelectorAll(".zone-cap").forEach(cb=>{
        cb.checked=(z.capabilities||[]).includes(cb.value);
      });
      openDrawer("zone-form");
    }));
    del.append(actionButton(z.enabled?"停用":"启用",async()=>{try{
      await api(`/v1/admin/managed-zones/${z.id}`,{method:"PUT",json:{enabled:!z.enabled}});toast("已更新");await loadZoneMgmt();}catch(e){toast(e.message);}}));
    del.append(actionButton("删除",async()=>{if(!confirm(`删除区域 ${z.id}？`))return;
      try{await api(`/v1/admin/managed-zones/${z.id}`,{method:"DELETE"});toast("已删除");await loadZoneMgmt();}catch(e){toast(e.message);}},true));
    tr.append(cell(z.id),cell(z.display_name),cell(z.kind==="data"?"数据":"管理"),
      cell((z.capabilities||[]).join(", ")||"—"),cell(z.gateway_cn),cell(z.container_name),
      cell(z.enabled?"启用":"停用",z.enabled?"status-enabled":"status-disabled"),del);zRows.append(tr);});
  const select=$("#zone-container");if(select){select.replaceChildren();
    (containers.containers||[]).forEach(c=>{const o=document.createElement("option");o.value=c.name;o.textContent=c.name;select.append(o);});}
}
$("#container-add-btn")?.addEventListener("click",()=>{resetEditing("container");openDrawer("container-form");});
document.querySelectorAll(".xt-drawer-close").forEach(btn=>{
  btn.addEventListener("click",()=>{const d=btn.closest(".xt-drawer");if(d)closeDrawer(d.id);});
});

$("#container-form")?.addEventListener("submit",async e=>{e.preventDefault();
  try{await api("/v1/admin/zone-containers",{method:"POST",json:{name:$("#container-name").value,
    physical_interface:$("#container-interface").value,subnet:$("#container-subnet").value,
    gateway_address:$("#container-address").value}});
    toast("容器已注册");closeDrawer("container-form");await loadZoneMgmt();}catch(e){toast(e.message);}});
$("#zone-add-btn")?.addEventListener("click",()=>{resetEditing("zone");openDrawer("zone-form");});

$("#zone-form")?.addEventListener("submit",async e=>{e.preventDefault();
  const caps=[...document.querySelectorAll(".zone-cap:checked")].map(i=>i.value);
  try{await api("/v1/admin/managed-zones",{method:"POST",json:{id:$("#zone-id").value,
    display_name:$("#zone-display-name").value,kind:$("#zone-kind").value,
    gateway_cn:$("#zone-gateway-cn").value,container_name:$("#zone-container").value,capabilities:caps}});
    toast("区域已添加");closeDrawer("zone-form");await loadZoneMgmt();}catch(e){toast(e.message);}});

async function loadPolicyMgmt(){
  if(state.effectivePolicy===undefined){ try{ state.effectivePolicy=await api("/v1/admin/effective-policy"); }catch{ state.effectivePolicy=null; } }
  renderPolicyRules(state.effectivePolicy);
  // v1 的传输流程不读取通道规则（能否传输由区域能力、角色权限和上传来源白名单决定）：
  // 本页只读展示已登记的规则，不提供添加、编辑、启停和删除。
  const data=await api("/v1/admin/channel-policies");
  const rows=$("#policy-mgmt-rows");rows.replaceChildren();
  if(!(data.policies||[]).length){rows.append(emptyRow(9,"暂无登记的通道规则。当前版本不按通道规则放行或拦截文件，无需在此配置。"));return;}
  (data.policies||[]).forEach(p=>{const tr=document.createElement("tr");
    tr.append(cell(String(p.id)),cell(p.source_zone),cell(p.destination_zone),
      cell(p.action,p.action==="allow"?"status-enabled":"status-disabled"),
      cell((p.required_scanners||[]).join(",")),cell(p.approval_required?p.approval_provider:"—"),
      cell(`${Math.floor(p.ttl_seconds/3600)}h`),cell((p.source_cidrs||[]).join(",")),
      cell(p.enabled?"启用":"停用",p.enabled?"status-enabled":"status-disabled"));rows.append(tr);});
}

async function loadWecomMgmt(){
  const data=await api("/v1/admin/wecom-workflows");const rows=$("#wecom-rows");rows.replaceChildren();
  (data.workflows||[]).forEach(w=>{const tr=document.createElement("tr");const del=document.createElement("td");
    del.append(actionButton(w.enabled?"禁用":"启用",async()=>{try{
      await api(`/v1/admin/wecom-workflows/${w.id}`,{method:"PUT",json:{enabled:!w.enabled}});toast("已更新");await loadWecomMgmt();}catch(e){toast(e.message);}}));
    del.append(actionButton("删除",async()=>{if(!confirm(`删除工作流 ${w.name}？`))return;
      try{await api(`/v1/admin/wecom-workflows/${w.id}`,{method:"DELETE"});toast("已删除");await loadWecomMgmt();}catch(e){toast(e.message);}},true));
    tr.append(cell(w.id),cell(w.name),cell(w.template_id),cell(w.corp_id||"—"),cell(w.agent_id||"—"),
      cell(w.enabled?"启用":"停用",w.enabled?"status-enabled":"status-disabled"),del);rows.append(tr);});
}
$("#wecom-add-btn")?.addEventListener("click",()=>{resetEditing("wecom");openDrawer("wecom-form");});

$("#wecom-form")?.addEventListener("submit",async e=>{e.preventDefault();
  try{await api("/v1/admin/wecom-workflows",{method:"POST",json:{id:$("#wecom-id").value,
    name:$("#wecom-name").value,template_id:$("#wecom-template").value,
    corp_id:$("#wecom-corp").value,agent_id:$("#wecom-agent").value,secret_file:$("#wecom-secret").value}});
    toast("工作流已添加");closeDrawer("wecom-form");await loadWecomMgmt();}catch(e){toast(e.message);}});

// ---- 存储管理（F5 前端） ----
// ---- 内容类型白名单（仅平台管理员可见/可用；后端 /v1/admin/content-types 同样校验）----
async function loadContentTypes(){
  const panel=$("#content-type-panel"); if(!panel) return;
  // 普通用户及非平台管理员的受限管理角色：整块不可见，也不发请求
  if(!state.globalAdmin){ panel.hidden=true; return; }
  panel.hidden=false;
  try{
    const data=await api("/v1/admin/content-types");
    state.contentTypes=data;
    const rows=$("#content-type-rows"); rows.replaceChildren();
    const all=[...data.builtin.map(t=>({...t,builtin:true})), ...data.custom.map(t=>({...t,builtin:false}))];
    all.forEach(t=>{
      const tr=document.createElement("tr");
      const action=document.createElement("td");
      if(!t.builtin){
        action.append(actionButton("删除",async()=>{
          if(!confirm(`删除自定义类型「${t.label}」（${t.media_type}）？之后该类型文件将重新被隔离。`))return;
          try{
            const current=(state.contentTypes?.custom||[]).filter(c=>c.media_type!==t.media_type);
            const result=await api("/v1/admin/content-types",{method:"PUT",json:{custom_types:current}});
            toast(result.restart_required?"已删除；生产模式需重封指纹并重启后生效":"已删除");
            await loadContentTypes();
          }catch(e){toast(e.message);}
        },true));
      } else action.textContent="—";
      tr.append(cell(t.media_type),cell(t.extension||"—"),
        cell(t.builtin?"（内置签名）":t.magic_hex,"hash"),cell(t.label),
        cell(t.builtin?"内置":"自定义",t.builtin?"status-enabled":"status-disabled"),action);
      rows.append(tr);
    });
  }catch(err){toast(err.message);}
}
$("#content-type-add-btn")?.addEventListener("click",()=>{
  if(!state.globalAdmin){toast("仅平台管理员可添加自定义类型");return;}
  for(const id of ["#ctype-label","#ctype-media-type","#ctype-magic-hex","#ctype-extension"])$(id).value="";
  openDrawer("content-type-form"); $("#ctype-label").focus();
});
$("#content-type-save")?.addEventListener("click",async()=>{
  if(!state.globalAdmin){toast("仅平台管理员可添加自定义类型");closeDrawer("content-type-form");return;}
  const mediaType=$("#ctype-media-type").value.trim().toLowerCase();
  const magicHex=$("#ctype-magic-hex").value.replace(/\s+/g,"").toLowerCase();
  const extension=$("#ctype-extension").value.trim().toLowerCase();
  const label=$("#ctype-label").value.trim();
  if(!mediaType||!magicHex||!label){toast("说明、媒体类型、魔数为必填");return;}
  try{
    const current=(state.contentTypes?.custom||[]).filter(c=>c.media_type!==mediaType);
    current.push({media_type:mediaType,extension,magic_hex:magicHex,label});
    const result=await api("/v1/admin/content-types",{method:"PUT",json:{custom_types:current}});
    toast(result.restart_required?"已保存；生产模式需重封指纹并重启后生效":"自定义类型已保存");
    closeDrawer("content-type-form"); await loadContentTypes();
  }catch(err){toast(err.message);}
});

async function loadStorageMgmt(){
  try{
    const data=await api("/v1/admin/storage-config");
    renderStorageSpace(data.space);
    $("#storage-backend-value").textContent=data.backend||"local";
    $("#storage-endpoint-value").textContent=data.s3_endpoint_url||"—";
    $("#storage-prefix-value").textContent=data.s3_bucket_prefix||"sfss";
    $("#storage-region-value").textContent=data.s3_region||"us-east-1";
    $("#storage-keyfile-value").textContent=data.s3_access_key_file||"—";
    $("#storage-secretfile-value").textContent=data.s3_secret_file||"—";
    $("#storage-current-backend").textContent=data.backend==="s3"?"S3 对象存储":"本地文件系统";
    const rows=$("#storage-bucket-rows");rows.replaceChildren();
    const prefix=data.s3_bucket_prefix||"sfss";
    const inventory={};
    (data.inventory||[]).forEach(item=>inventory[item.bucket_class]=item);
    const uses={"inbound-isolation":"传入文件隔离扫描","inbound-released":"传入文件已放行",
                "outbound-isolation":"外发文件隔离扫描","outbound-released":"外发文件已放行至绿区",
                "archive":"过期文件归档（保留期后转存）"};
    const classes=[...service_classes(data)];
    function service_classes(d){const base=["inbound-isolation","inbound-released","outbound-isolation","outbound-released"];if(d.archive_enabled)base.push("archive");return base;}
    buckets_loop:
    for(const cls of classes){
      const inv=inventory[cls]||{objects:0,bytes:0};
      const tr=document.createElement("tr");
      tr.append(cell(`${prefix}-${cls}`),cell(uses[cls]||cls),
        cell(String(inv.objects)),cell(formatSize(inv.bytes)),
        cell(data.backend==="s3"?"启用":"未启用",data.backend==="s3"?"status-enabled":""));
      rows.append(tr);
    }
    $("#storage-backend").value=data.backend||"local";
    $("#storage-endpoint").value=data.s3_endpoint_url||"";
    $("#storage-prefix").value=data.s3_bucket_prefix||"sfss";
    $("#storage-region").value=data.s3_region||"us-east-1";
    $("#storage-keyfile").value=data.s3_access_key_file||"";
    $("#storage-secretfile").value=data.s3_secret_file||"";
  }catch(err){ toast(err.message); }
}
$("#storage-form")?.addEventListener("submit",async e=>{e.preventDefault();
  try{
    const result=await api("/v1/admin/storage-config",{method:"PUT",json:{
      storage_backend:$("#storage-backend").value,
      s3_endpoint_url:$("#storage-endpoint").value,
      s3_bucket_prefix:$("#storage-prefix").value,
      s3_region:$("#storage-region").value,
      s3_access_key_file:$("#storage-keyfile").value,
      s3_secret_file:$("#storage-secretfile").value}});
    toast(result.restart_required?"配置已暂存，需重启生效":"配置已保存");
    await loadStorageMgmt();
  }catch(err){ toast(err.message); }});

/* ---- 存储空间（存储管理页）：占用比例、明细与提醒阈值 ----
 * 数字全部来自 /v1/admin/storage-config 的 space。占用比例按“总容量 − 安全余量”算，到 100% 时上传被拒；
 * 提醒阈值经 PUT /v1/admin/storage-alert 保存，不计入配置指纹，立即生效。 */
function formatCapacity(bytes){const units=["B","KB","MB","GB","TB"];let value=Math.max(0,Number(bytes)||0);for(const unit of units){if(value<1024||unit==="TB")return unit==="B"?`${value.toFixed(0)} ${unit}`:`${value.toFixed(1)} ${unit}`;value/=1024;}return "";}
function renderStorageSpace(space){
  const fill=$("#storage-usage-fill");if(!fill||!space)return;
  const percent=Math.max(0,Math.min(100,Number(space.used_percent)||0)),alert=space.alert===true,threshold=Number(space.alert_percent);
  fill.style.width=`${percent}%`;fill.setAttribute("aria-valuenow",String(percent));fill.classList.toggle("is-alert",alert);
  const big=$("#storage-space-percent");big.textContent=`${percent}%`;big.classList.toggle("is-alert",alert);
  $("#storage-total").textContent=formatCapacity(space.total_bytes);
  $("#storage-consumed").textContent=formatCapacity(space.consumed_bytes);
  $("#storage-free").textContent=formatCapacity(space.free_bytes);
  $("#storage-available").textContent=formatCapacity(space.available_bytes);
  $("#storage-space-detail").textContent=`安全余量 ${formatCapacity(space.reserve_bytes)} 不用来放文件（空余低于它时上传被拒）；文件可用空间 ${formatCapacity(space.capacity_bytes)}，已占用 ${percent}%`+(alert?"，已达到提醒阈值":"，提醒阈值 "+threshold+"%");
  $("#storage-alert-percent").value=threshold;
  applyStorageAlert(space);
}
$("#storage-alert-open")?.addEventListener("click",()=>{ void showPage("storage-mgmt"); });
$("#storage-alert-form")?.addEventListener("submit",async e=>{e.preventDefault();
  const status=$("#storage-alert-status");status.textContent="";status.className="";
  try{
    const result=await api("/v1/admin/storage-alert",{method:"PUT",json:{percent:Number($("#storage-alert-percent").value)}});
    renderStorageSpace(result.space);
    status.textContent=`提醒阈值已保存为 ${result.percent}%，立即生效。`;
  }catch(err){ status.textContent=err.message;status.className="is-error"; }});

// Refresh the visible page while visible so asynchronous scan verdicts appear after upload.
setInterval(()=>{
  if(document.hidden||(!state.token&&!state.cookieSession))return;
  if(state.page==="transfer-upload"&&state.objectCount<=100)void loadObjects();
  if(state.page==="transfer-submit"&&state.outboundCount<=100)void loadOutbound();
  if(state.page==="approvals")void loadApprovals();
  if(state.approvalApprover&&outboundAvailable())void refreshApprovalBadge();
},300000);

// Only accelerate refresh while a visible transfer list has unfinished scans.
setInterval(()=>{
  if(document.hidden||(!state.token&&!state.cookieSession))return;
  if(state.page==="transfer-upload"&&!state.objectLoading&&state.objectCount<=100&&$("#object-rows .active-scan"))void loadObjects();
  if(state.page==="transfer-submit"&&!state.outboundLoading&&state.outboundCount<=100&&$("#outbound-rows .active-scan"))void loadOutbound();
},5000);

document.addEventListener("visibilitychange",()=>{
  if(!document.hidden&&state.page==="monitor-scanners"&&state.globalAdmin)void loadClamavDatabase();
});

// ---- 抽屉保存按钮（aside 不触发 submit，改用 click） ----
$("#container-save")?.addEventListener("click",async()=>{
  const name=$("#container-name")?.value?.trim();
  const iface=$("#container-interface")?.value?.trim();
  if(!name||!iface){toast("容器名称和物理接口必填");return;}
  const body={physical_interface:iface,subnet:$("#container-subnet")?.value?.trim()||"",
    gateway_address:$("#container-address")?.value?.trim()||""};
  try{
    if(editing.container){
      await api(`/v1/admin/zone-containers/${encodeURIComponent(editing.container)}`,{method:"PUT",json:body});
      toast("容器已更新");
    }else{
      await api("/v1/admin/zone-containers",{method:"POST",json:{name:name,...body}});
      toast("容器已注册");
    }
    resetEditing("container");closeDrawer("container-form");await loadZoneMgmt();
  }catch(e){toast(e.message);}
});
$("#zone-save")?.addEventListener("click",async()=>{
  const zid=$("#zone-id")?.value?.trim();
  const name=$("#zone-display-name")?.value?.trim();
  const cn=$("#zone-gateway-cn")?.value?.trim();
  const container=$("#zone-container")?.value;
  if(!zid||!name||!cn||!container){toast("所有字段必填");return;}
  const caps=[...document.querySelectorAll(".zone-cap:checked")].map(i=>i.value);
  try{
    if(editing.zone){
      await api(`/v1/admin/managed-zones/${encodeURIComponent(editing.zone)}`,{method:"PUT",json:{
        display_name:name,gateway_cn:cn,container_name:container,capabilities:caps}});
      toast("区域已更新，注册表已重建");
    }else{
      await api("/v1/admin/managed-zones",{method:"POST",json:{
        id:zid,display_name:name,kind:$("#zone-kind")?.value||"data",
        gateway_cn:cn,container_name:container,capabilities:caps}});
      toast("区域已添加，注册表已重建");
    }
    resetEditing("zone");closeDrawer("zone-form");await loadZoneMgmt();
  }catch(e){toast(e.message);}
});
$("#wecom-save")?.addEventListener("click",async()=>{
  const wid=$("#wecom-id")?.value?.trim();
  const name=$("#wecom-name")?.value?.trim();
  const tpl=$("#wecom-template")?.value?.trim();
  if(!wid||!name||!tpl){toast("工作流 ID、名称和模板 ID 必填");return;}
  try{await api("/v1/admin/wecom-workflows",{method:"POST",json:{
    id:wid,name:name,template_id:tpl,
    corp_id:$("#wecom-corp")?.value?.trim()||"",
    agent_id:$("#wecom-agent")?.value?.trim()||"",
    secret_file:$("#wecom-secret")?.value?.trim()||""}});
    toast("工作流已添加");closeDrawer("wecom-form");await loadWecomMgmt();}catch(e){toast(e.message);}
});


// ---- 已放行文件下载页（按区域合并显示传入+外发） ----
async function loadDownloadPage(){
  const rows=$("#download-rows"); if(!rows)return;
  rows.replaceChildren();
  const inbound=transferAllowed("inbound_download"), outbound=transferAllowed("outbound_download");
  $("#download-zone-title").textContent=inbound&&outbound?"已放行文件":inbound?"传入放行文件":"审批放行的外发文件";
  $("#download-zone-desc").textContent="仅显示本人可在当前入口下载的文件。";
  try{
    const [inboundData,outboundData]=await Promise.all([
      inbound?api("/v1/objects?limit=50"):null,outbound?api("/v1/outbound?limit=50"):null
    ]);
    const items=[];
    if(inboundData){
      const objs=inboundData.objects||[];
      objs.filter(o=>o.state==="released").forEach(o=>items.push({...o,source:"传入",media:o.media_type,downloadUrl:`/v1/objects/${o.id}/download`,zone:"red"}));
    }
    if(outboundData){
      const transfers=outboundData.transfers||[];
      transfers.filter(t=>t.state==="released_to_green").forEach(t=>items.push({...t,source:"外发",media:t.classification||"—",downloadUrl:`/v1/outbound/${t.id}/download`,zone:"green"}));
    }
    if(!items.length){ rows.append(emptyRow(7,"暂无可下载文件")); return; }
    items.forEach(item=>{
      const tr=document.createElement("tr");
      const file=document.createElement("td");file.className="file-cell";
      const strong=document.createElement("strong");strong.textContent=item.filename;
      const small=document.createElement("small");small.textContent=new Date((item.created_at||0)*1000).toLocaleString();
      file.append(strong,small);
      const src=document.createElement("td");
      const chip=document.createElement("span");chip.className=`zone ${item.zone}`;chip.textContent=item.source;
      src.append(chip);
      const action=document.createElement("td");
      if(!state.globalAdmin){
        const btn=document.createElement("button");btn.className="secondary download";btn.textContent="下载";
        btn.onclick=async()=>{ try{
          await downloadFile(item.downloadUrl,item,currentZone==="development"?item.zone:currentZone);
          toast("下载完成");
        }catch(e){toast(e.message)} };
        action.append(btn);
      }else action.textContent="—";
      tr.append(file,src,cell(item.media),cell((item.sha256||"").slice(0,12)+"…"),cell(formatSize(item.size||0)),
        cell(new Date((item.created_at||0)*1000).toLocaleString()),action);
      rows.append(tr);
    });
  }catch(err){toast(err.message)}
}
$("#download-refresh")?.addEventListener("click",()=>loadDownloadPage());

// ---- 统一用户添加/编辑抽屉 ----
function updateRoleDescription(role){
  const meta=roleById(role);
  const el=document.getElementById("user-form-desc");
  if(el)el.textContent=meta?(meta.description||""):"";
  const pwLabel=document.getElementById("user-form-password-label");
  const pwInput=document.getElementById("user-form-password");
  const isService=role==="service"||Boolean(meta&&meta.principal_type==="service");
  if(pwLabel&&pwInput){
    // SSO 部署里口令只能在主机上用 sfss-admin 设置：抽屉不提供口令输入
    if(isService||state.authBackend==="oidc"){pwLabel.hidden=true;pwInput.required=false;pwInput.value="";}
    else{pwLabel.hidden=false;pwInput.required=!editing.user;}
  }
}

document.getElementById("user-form-role")?.addEventListener("change",function(){
  updateRoleDescription(this.value||"user");
});

document.getElementById("user-add-btn")?.addEventListener("click",function(){
  editing.user=null;
  document.getElementById("user-form-title").textContent="添加用户";
  var nameInput=document.getElementById("user-form-name");
  nameInput.value="";nameInput.readOnly=false;
  document.getElementById("user-form-role").value="user";
  var pw=document.getElementById("user-form-password");
  pw.value="";pw.required=true;
  updateRoleDescription("user");
  openDrawer("user-form");
});

document.getElementById("user-form-save")?.addEventListener("click",async function(){
  var username=document.getElementById("user-form-name")?.value?.trim();
  var role=document.getElementById("user-form-role")?.value;
  var password=document.getElementById("user-form-password")?.value;
  if(!username){toast("用户名必填");return}
  if(!editing.user&&state.authBackend==="oidc"){toast("人员账号由企业 SSO 自动创建；应急管理员请在主机上用命令设置");return}
  if(!editing.user&&role!=="service"&&(!password||password.length<8)){
    toast("人员账号密码至少8位");return;
  }
  try{
    if(editing.user){
      var body={role:role};
      if(password&&password.length>=8)body.password=password;
      await api("/v1/admin/users/"+encodeURIComponent(editing.user),{method:"PUT",json:body});
      toast("已更新 "+editing.user);
    }else{
      var body2={username:username,role:role};
      if(role!=="service"&&password)body2.password=password;
      await api("/v1/admin/users",{method:"POST",json:body2});
      toast("已创建 "+username);
    }
    editing.user=null;closeDrawer("user-form");await loadAdmin();
  }catch(e){toast(e.message)}
});

// ---- 用户删除 ----
async function deleteUser(username){
  if(!confirm(`确定删除用户 ${username}？\n其文件记录将保留（上传人标记为 deleted），会话和令牌将被清除。`))return;
  try{
    await api(`/v1/admin/users/${encodeURIComponent(username)}`,{method:"DELETE"});
    toast(`已删除 ${username}`);await loadAdmin();
  }catch(e){toast(e.message)}
}

// ---- 角色管理 ----
async function loadRoles(){
  try{
    const data=await api("/v1/admin/roles");
    rolesCache=data.roles||[];syncRoleOptions();
    const rows=$("#role-rows");if(!rows)return;
    rows.replaceChildren();
    rolesCache.forEach(role=>{
      const tr=document.createElement("tr");
      const actions=document.createElement("td");
      {
        actions.append(actionButton("编辑",()=>{
          editing.role=role.id;
          $("#role-form-title").textContent="编辑角色 — "+(role.label||role.id);
          $("#role-form-id").value=role.id;$("#role-form-id").readOnly=true;
          $("#role-form-label").value=role.label||"";
          $("#role-form-desc").value=role.description||"";
          document.querySelectorAll(".role-cap").forEach(cb=>{cb.checked=(role.capabilities||[]).includes(cb.value)});
          document.querySelectorAll(".role-page").forEach(cb=>{cb.checked=(role.admin_pages||[]).includes(cb.value)});
          $("#role-form-approve").checked=Boolean(role.can_approve);
          $("#role-form-transfer").checked=Boolean(role.can_transfer);
          openDrawer("role-form");
        }));
        if(!role.is_system){
          actions.append(actionButton("删除",async()=>{
            if(!confirm(`删除角色 ${role.label||role.id}？`))return;
            try{await api(`/v1/admin/roles/${role.id}`,{method:"DELETE"});toast("已删除");await loadRoles();}
            catch(e){toast(e.message)}
          },true));
        }
      }
      tr.append(
        cell(role.id),
        cell(role.label||"—"),
        cell((role.capabilities||[]).join("、")||"—"),
        cell(role.can_approve?"✓":"—"),
        cell((role.admin_pages||[]).map(p=>p==="*"?"全部页面":p).join("、")||"—"),
        cell(role.is_system?"系统":"自定义",role.is_system?"":"status-enabled"),
        actions);
      rows.append(tr);
    });
  }catch(err){toast(err.message)}
}

$("#role-add-btn")?.addEventListener("click",()=>{
  editing.role=null;
  $("#role-form-title").textContent="创建角色";
  $("#role-form-id").value="";$("#role-form-id").readOnly=false;
  $("#role-form-label").value="";
  $("#role-form-desc").value="";
  document.querySelectorAll(".role-cap,.role-page").forEach(cb=>{cb.checked=false});
  $("#role-form-approve").checked=false;
  $("#role-form-transfer").checked=true;
  openDrawer("role-form");
});

$("#role-form-save")?.addEventListener("click",async()=>{
  const rid=$("#role-form-id")?.value?.trim();
  const label=$("#role-form-label")?.value?.trim();
  if(!rid||!label){toast("角色 ID 和名称必填");return}
  const caps=[...document.querySelectorAll(".role-cap:checked")].map(i=>i.value);
  const pages=[...document.querySelectorAll(".role-page:checked")].map(i=>i.value);
  const body={label:label,description:$("#role-form-desc")?.value||"",
    capabilities:caps,admin_pages:pages,
    can_approve:$("#role-form-approve")?.checked||false,
    can_transfer:$("#role-form-transfer")?.checked||false};
  try{
    if(editing.role){
      await api(`/v1/admin/roles/${editing.role}`,{method:"PUT",json:body});
      toast("角色已更新");
    }else{
      await api("/v1/admin/roles",{method:"POST",json:{id:rid,...body}});
      toast("角色已创建");
    }
    editing.role=null;closeDrawer("role-form");await loadRoles();
  }catch(e){toast(e.message)}
});

/* ---- 审批：待我审批（区域门户）、审批决定与记录、审批流程配置（管理台）----
 * 数据全部来自接口：待办 /v1/approvals/pending；审批决定 /v1/outbound/<id>/decision；
 * 流程定义 /v1/admin/approval-workflow；全部申请 /v1/admin/approval-requests；
 * 审批人身份随 /v1/me 的 approval_approver 下发（后端按“是不是审批人”和“当前门户是不是开通的审批入口”一起算），
 * 状态、决定、通知类型的名称都来自 labels。审批人是域用户，在开通为审批入口的区域门户（管理台「审批流程」页的
 * “审批入口”，默认绿区开、红区关）的“待我审批”里处理；申请人被驳回后可在“提交外发”里修改重提。 */
function clockText(value){ return value ? new Date(value * 1000).toLocaleString() : "—"; }
function levelText(approval){
  return `第 ${approval.current_level}/${approval.level_count} 级${approval.level_name ? `（${approval.level_name}）` : ""}`;
}
function approversText(approval){ return (approval.approvers || []).join("、") || "—"; }
function approvalProgress(transfer){
  const approval = transfer.approval; if(!approval) return "";
  const name = approvalStates[approval.state] || approval.state;
  return approval.state === "pending" ? `${name} · ${levelText(approval)} · 待 ${approversText(approval)} 处理` : name;
}
function setApprovalBadge(count){
  const badge = $("#approvals-badge"); if(!badge) return;
  badge.textContent = String(count); badge.hidden = !(count > 0);
}
async function refreshApprovalBadge(){
  if(!state.approvalApprover || !outboundAvailable()){ setApprovalBadge(0); return; }
  try{ setApprovalBadge(((await api("/v1/approvals/pending")).requests || []).length); }
  catch{ setApprovalBadge(0); }
}
async function loadApprovals(){
  const rows = $("#approval-todo-rows"); if(!rows) return;
  rows.replaceChildren();
  let requests = [];
  try{ requests = (await api("/v1/approvals/pending")).requests || []; }
  catch(err){ toast(err.message); }
  setApprovalBadge(requests.length);
  const status = $("#approvals-status");
  if(status) status.textContent = requests.length ? `共 ${requests.length} 份等你处理；过了审批时限会自动过期` : "当前没有等你处理的申请";
  if(!requests.length){ rows.append(emptyRow(7, "当前没有等你处理的申请。")); return; }
  requests.forEach(item=>{
    const tr = document.createElement("tr");
    const file = document.createElement("td"); file.className = "file-cell";
    const strong = document.createElement("strong"); strong.textContent = item.filename;
    const small = document.createElement("small"); small.textContent = `${formatSize(item.size)} · ${clockText(item.created_at)} 提交`;
    file.append(strong, small);
    const actions = document.createElement("td");
    actions.append(actionButton("证据", ()=>showApprovalEvidence(item)));
    actions.append(actionButton("批准", ()=>openDecisionDialog(item, true)));
    actions.append(actionButton("拒绝", ()=>openDecisionDialog(item, false), true));
    tr.append(file, cell(item.uploader), cell(item.classification || "—"), cell(levelText(item)),
              cell(clockText(item.level_entered_at)), cell(clockText(item.approval_expires_at)), actions);
    rows.append(tr);
  });
}
async function refreshAfterDecision(){
  await loadApprovals();
  await loadOutbound();
  if(state.globalAdmin) await loadAdmin();
}
function openDecisionDialog(transfer, approved){
  document.querySelectorAll("dialog.report-dialog").forEach(existing=>existing.remove());
  const dialog = document.createElement("dialog"); dialog.className = "report-dialog";
  const heading = document.createElement("h3"); heading.textContent = `${approved ? "批准" : "拒绝"}：${transfer.filename}`;
  const meta = document.createElement("p"); meta.className = "report-body";
  meta.textContent = [
    `申请人：${transfer.uploader}`, `大小：${formatSize(transfer.size)}`, `分类：${transfer.classification || "未分类"}`,
    `外发用途：${transfer.purpose || "（未填写）"}`, "", "扫描结论：", formatScanDetail(transfer.scan_detail), "",
    approved ? "批准后进入下一级；最后一级批准后文件放行到绿区。" : "驳回后申请人可以修改文件重新提交，请写明需要修改什么。"
  ].join("\n");
  const label = document.createElement("label"); label.className = "decision-comment";
  label.textContent = approved ? "审批意见（可选）" : "驳回原因（必填）";
  const textarea = document.createElement("textarea"); textarea.rows = 4; textarea.maxLength = 1000;
  label.append(textarea);
  const actions = document.createElement("div"); actions.className = "report-actions decision-actions";
  const cancel = document.createElement("button"); cancel.type = "button"; cancel.className = "secondary"; cancel.textContent = "取消";
  cancel.onclick = ()=>dialog.close();
  const confirm = document.createElement("button"); confirm.type = "button";
  confirm.className = approved ? "primary" : "secondary danger";
  confirm.textContent = approved ? "确认批准" : "确认拒绝";
  confirm.onclick = async ()=>{
    const comment = (textarea.value || "").trim();
    if(!approved && !comment){ toast("请填写驳回原因"); textarea.focus(); return; }
    confirm.disabled = true;
    try{
      await api(`/v1/outbound/${transfer.id}/decision`, {method:"POST", json:{approved, comment}});
      toast(approved ? "已批准" : "已驳回");
      dialog.close();
      await refreshAfterDecision();
    }catch(err){ toast(err.message); confirm.disabled = false; }
  };
  actions.append(cancel, confirm);
  dialog.append(heading, meta, label, actions);
  dialog.addEventListener("close", ()=>dialog.remove());
  document.body.append(dialog); dialog.showModal(); textarea.focus();
}
function showApprovalHistory(transfer){
  const approval = transfer.approval || {};
  const history = approval.history || [];
  const lines = [`流程：${approval.workflow_name || "—"} · 状态：${approvalStates[approval.state] || approval.state || "—"}`];
  if(approval.state === "pending") lines.push(`当前：${levelText(approval)} · 待 ${approversText(approval)} 处理`);
  history.forEach(step=>lines.push(
    `第 ${step.level_order} 级 · ${step.username} · ${approvalDecisions[step.decision] || step.decision}${step.comment ? `：${step.comment}` : ""} · ${clockText(step.created_at)}`));
  if(!history.length) lines.push("尚无处理记录");
  openEvidenceDialog(`审批记录 · ${transfer.filename}`, lines);
}
/* 驳回后修改重提：沿用“提交外发”的表单，上传时带上被驳回的那次申请（multipartUpload → POST /v1/uploads 的 supersedes）。
   表单自己要让人看出它在“重新提交”：标题、说明、按钮和上次的驳回原因都在表单里，并滚到顶栏下方；提交或取消后恢复。
   此前只在表单下方留一行提示，表单本身和新建申请时一模一样，看不出来该在哪里操作。 */
const OUTBOUND_FORM_DEFAULTS = {title:"提交外发", lead:"提交后进入审批流程。请填写外发用途，审批员将据此判断。", submit:"提交外发审批"};
function resubmitMode(on){
  const form = $("#outbound-upload-form"); if(!form) return;
  const classes = String(form.className || "").split(/\s+/).filter(name => name && name !== "resubmitting");
  form.className = classes.concat(on ? ["resubmitting"] : []).join(" ");
}
function startResubmit(transfer){
  const input = $("#outbound-supersedes"); if(!input) return;
  input.value = transfer.id;
  $("#outbound-form-title").textContent = `重新提交：${transfer.filename}`;
  $("#outbound-form-lead").textContent = "上传修改后的文件并填写外发用途。新的申请会取代被驳回的那次，重新走审批流程。";
  $("#outbound-resubmit-text").textContent = `正在重新提交“${transfer.filename}”的修改版：请选择修改后的文件并填写外发用途，然后提交。`;
  // 上次是谁、以什么决定处理的、原因是什么：优先取审批记录的最后一步，旧的本地审批没有记录时取申请上的字段。
  const last = ((transfer.approval || {}).history || []).slice(-1)[0];
  const actor = last ? last.username : transfer.approval_actor;
  const comment = last ? last.comment : transfer.approval_comment;
  const decision = approvalDecisions[(last || {}).decision] || approvalDecisions.rejected || "处理";
  $("#outbound-resubmit-reason").textContent = `上次${actor ? `由 ${actor} ` : ""}${decision}：${comment || "（未填写原因）"}`;
  $("#outbound-resubmit-note").hidden = false;
  $("#outbound-submit").textContent = "提交修改版";
  if(transfer.purpose && !$("#outbound-purpose").value) $("#outbound-purpose").value = transfer.purpose;
  resubmitMode(true);
  $("#outbound-upload-form").scrollIntoView?.({block:"start"});     // 卡片顶部停在吸顶顶栏下方（样式里的 scroll-margin-top）
  $("#outbound-file")?.focus({preventScroll:true});
}
function cancelResubmit(){
  const input = $("#outbound-supersedes"); if(!input) return;
  input.value = "";
  $("#outbound-form-title").textContent = OUTBOUND_FORM_DEFAULTS.title;
  $("#outbound-form-lead").textContent = OUTBOUND_FORM_DEFAULTS.lead;
  $("#outbound-submit").textContent = OUTBOUND_FORM_DEFAULTS.submit;
  $("#outbound-resubmit-text").textContent = "";
  $("#outbound-resubmit-reason").textContent = "";
  $("#outbound-resubmit-note").hidden = true;
  resubmitMode(false);
}

/* ---- 审批流程配置（管理台）：流程定义存在数据库里，经 /v1/admin/approval-workflow 读写 ----
   页面布局：一张表单（#approval-flow-form）分两张卡片——“外发审批流程”与“审批入口与通知渠道”，卡片里按组分区
   （.config-group）；“保存流程”和保存结果在随页面滚动的操作条上（.config-actions）。样式见 styles.css 末尾“审批流程页的布局”。 */
function approverLabel(user){
  // 选项里带上邮箱和状态：选了没有邮箱的人，审批通知就送不到他。
  const notes = [user.enabled === 0 || user.enabled === false ? "已停用" : "", user.email ? "" : "未设邮箱"].filter(Boolean);
  return user.username + (user.email ? `（${user.email}）` : "") + (notes.length ? ` · ${notes.join("，")}` : "");
}
function approvalLevelRow(level, index){
  const row = document.createElement("div"); row.className = "approval-level";
  const order = document.createElement("span"); order.className = "approval-level-order"; order.textContent = String(index + 1);
  const nameLabel = document.createElement("label"); nameLabel.textContent = "级别";
  // 级别名称从可自定义的列表里选（approvalLevelNames），不再手写；别的级别已选的名称在这里置灰。
  const nameSelect = document.createElement("select"); nameSelect.className = "approval-level-name";
  approvalNameOptions(nameSelect, level.name || "", approvalLevelNamesInUse().concat(level.name || ""), index);
  nameLabel.append(nameSelect);
  const approversLabel = document.createElement("label"); approversLabel.textContent = "审批人（可多选；任一人处理即通过）";
  const select = document.createElement("select"); select.multiple = true; select.className = "approval-level-approvers";
  const chosen = level.approvers || [];
  const known = approvalUsersCache.filter(user=>!chosen.includes(user.username));
  // 已选的人排在前面；不在账号列表里的人（例如尚未登录过企业 SSO 的账号）也保留，不会被静默丢掉。
  chosen.concat(known.map(user=>user.username)).forEach(username=>{
    const user = approvalUsersCache.find(item=>item.username === username);
    const option = document.createElement("option"); option.value = username;
    option.textContent = user ? approverLabel(user) : username;
    option.selected = chosen.includes(username);
    select.append(option);
  });
  approversLabel.append(select);
  const remove = actionButton("删除级别", ()=>{ row.remove(); renumberApprovalLevels(); }, true);
  row.append(order, nameLabel, approversLabel, remove);
  return row;
}
/* 级别名称：管理台维护的一份可自定义的列表，各级别从这里选（此前每级是一个手写的文本框）。名称可以先定义、留到以后用；
   同一个名称在一份流程里只用一次。进行中的申请用的是发起时的流程快照，增减名称不影响它们。 */
function approvalLevelNamesInUse(){
  // 各级别当前选中的名称（按级别顺序）；还没选的是空串
  return [...document.querySelectorAll("#approval-levels .approval-level-name")].map(select => (select.selectedOptions[0] || {}).value || "");
}
function approvalNameOptions(select, current, inUse, index){
  select.replaceChildren();
  const blank = document.createElement("option"); blank.value = ""; blank.textContent = "选择级别名称"; select.append(blank);
  approvalLevelNames.forEach(name=>{
    const option = document.createElement("option"); option.value = name; option.textContent = name;
    const usedBy = inUse.indexOf(name);
    option.disabled = name !== current && usedBy >= 0 && usedBy !== index;
    if(option.disabled) option.textContent = `${name}（已用于第 ${usedBy + 1} 级）`;
    option.selected = name === current;
    select.append(option);
  });
  // 这一级的名称不在列表里（旧数据）：保留为已选项，保存时随列表一起提交，不会被静默丢掉。
  if(current && !approvalLevelNames.includes(current)){
    const option = document.createElement("option"); option.value = current; option.textContent = current; option.selected = true; select.append(option);
  }
  if(!current) blank.selected = true;
}
function refreshApprovalLevelNames(){
  const selects = [...document.querySelectorAll("#approval-levels .approval-level-name")];
  const inUse = selects.map(select => (select.selectedOptions[0] || {}).value || "");
  selects.forEach((select, index)=>approvalNameOptions(select, inUse[index], inUse, index));
  renderApprovalLevelNameList();
}
function renderApprovalLevelNameList(){
  const list = $("#approval-level-name-list"); if(!list) return;
  list.replaceChildren();
  approvalLevelNames.forEach(name=>{
    const chip = document.createElement("span"); chip.className = "level-name-chip";
    const label = document.createElement("span"); label.textContent = name;
    chip.append(label, actionButton("移除", ()=>removeApprovalLevelName(name), true));
    list.append(chip);
  });
}
function addApprovalLevelName(){
  const input = $("#approval-level-name-new");
  const name = String(input.value || "").trim();
  if(!name){ toast("请填写级别名称"); return; }
  if(name.length > 32){ toast("级别名称最多 32 个字符"); return; }
  if(approvalLevelNames.includes(name)){ toast(`级别名称“${name}”已经有了`); return; }
  approvalLevelNames.push(name); input.value = "";
  refreshApprovalLevelNames();
}
function removeApprovalLevelName(name){
  const usedBy = approvalLevelNamesInUse().indexOf(name);
  if(usedBy >= 0){ toast(`“${name}”正被第 ${usedBy + 1} 级使用：先给那一级另选一个名称`); return; }
  approvalLevelNames = approvalLevelNames.filter(item => item !== name);
  refreshApprovalLevelNames();
}
function renumberApprovalLevels(){
  document.querySelectorAll("#approval-levels .approval-level").forEach((row, index)=>{
    row.querySelector(".approval-level-order").textContent = String(index + 1);
  });
  refreshApprovalLevelNames();       // “已用于第 N 级”的提示随重新编号一起更新
}
function renderApprovalLevels(levels){
  const container = $("#approval-levels"); if(!container) return;
  container.replaceChildren();
  (levels && levels.length ? levels : [{}]).forEach((level, index)=>container.append(approvalLevelRow(level, index)));
  refreshApprovalLevelNames();
}
function renderApprovalDeliveryProblems(problems){
  const rows = $("#approval-delivery-rows"); if(!rows) return;
  rows.replaceChildren();
  if(!problems.length){ rows.append(emptyRow(7, "没有未送到的通知。")); return; }
  problems.forEach(problem=>{
    const tr = document.createElement("tr");
    tr.append(cell(problem.filename || "—"), cell(approvalNotices[problem.kind] || problem.kind), cell(problem.recipient),
              cell(problem.channel ? (notifyChannels[problem.channel] || problem.channel) : "—"),
              cell(approvalDelivery[problem.delivery_state] || problem.delivery_state || "—"),
              cell(String(problem.attempts)), cell(problem.error || "—"));
    rows.append(tr);
  });
}
async function loadApprovalRequests(){
  const rows = $("#approval-request-rows"); if(!rows) return;
  rows.replaceChildren();
  let requests = [];
  try{ requests = (await api("/v1/admin/approval-requests")).requests || []; }
  catch(err){ toast(err.message); }
  if(!requests.length){ rows.append(emptyRow(6, "还没有外发审批申请。")); return; }
  requests.forEach(item=>{
    const approval = item.approval || {};
    const history = approval.history || [];
    const last = history[history.length - 1];
    const outcome = item.request_state === "pending" ? `${levelText(approval)} · 待 ${approversText(approval)} 处理`
      : last ? `第 ${last.level_order}/${approval.level_count} 级 · ${last.username} · ${approvalDecisions[last.decision] || last.decision}${last.comment ? `：${last.comment}` : ""}`
      : "—";
    const tr = document.createElement("tr");
    tr.append(cell(item.filename), cell(item.uploader), cell(approvalStates[item.request_state] || item.request_state || "—"),
              cell(outcome, "wrap"), cell(clockText(item.created_at)),
              cell(item.request_state === "pending" ? clockText(item.approval_expires_at) : "—"));
    rows.append(tr);
  });
}
/* 审批入口：哪些区域门户可以处理审批。名单与当前值都来自接口：workflow.portals 是可以作为入口的门户（外发文件落地的
   那一侧）及各自的开关；workflow.portals_closed 是永远不能处理审批的门户（提交外发的一侧）——只显示“不允许”，没有
   开关。名称用区域目录（/v1/me 的 zones）里当前的显示名，页面里不写死。管理面不是门户，不在这里出现。 */
function renderApprovalPortals(portals, closed){
  const container = $("#approval-portals"); if(!container) return;
  container.replaceChildren();
  const current = portals || {}, refused = closed || [];
  approvalPortalSwitches = [];
  zoneCatalog.filter(zone => zone.kind === "data").forEach(zone => {
    const label = document.createElement("label");
    const input = document.createElement("input"); input.type = "checkbox";
    if(refused.includes(zone.id)){
      label.className = "check-label config-closed";
      label.textContent = `${zone.displayName}门户不允许处理审批`;
      input.disabled = true;
    }else{
      label.className = "check-label";
      label.textContent = `${zone.displayName}门户可以处理审批`;
      input.checked = Boolean(current[zone.id]);
      approvalPortalSwitches.push({zone: zone.id, input});
    }
    label.append(input);
    container.append(label);
  });
}
/* 邮件服务器的各项只在勾选“发送邮件”时显示：没勾选时用不着，收起来页面短一截。填过的值留在输入框里，提交时照常带上。 */
function syncApprovalEmailFields(){
  const on = Boolean($("#approval-email-notify")?.checked);
  for(const id of ["#approval-smtp-fields", "#approval-password-status"]){
    const element = $(id); if(element) element.hidden = !on;
  }
}
$("#approval-email-notify")?.addEventListener("change", syncApprovalEmailFields);
async function loadApprovalFlow(){
  if(!$("#approval-flow-form")) return;
  let data;
  try{ data = await api("/v1/admin/approval-workflow"); }
  catch(err){ toast(err.message); return; }
  const workflow = data.workflow || {};
  const email = workflow.email || {};
  $("#approval-flow-enabled").checked = Boolean(workflow.enabled);
  $("#approval-flow-name").value = workflow.name || "";
  $("#approval-remind-after").value = workflow.remind_after_minutes || 0;
  $("#approval-remind-repeat").value = workflow.remind_repeat_minutes || 0;
  renderApprovalPortals(workflow.portals, workflow.portals_closed);
  const security = $("#approval-smtp-security"); security.replaceChildren();
  Object.entries(smtpSecurity).forEach(([value, text])=>{
    const option = document.createElement("option"); option.value = value; option.textContent = text; security.append(option);
  });
  $("#approval-email-notify").checked = Boolean(email.notify);
  syncApprovalEmailFields();
  $("#approval-smtp-host").value = email.host || "";
  $("#approval-smtp-port").value = email.port || 587;
  security.value = email.security || "starttls";
  $("#approval-smtp-username").value = email.username || "";
  $("#approval-smtp-sender").value = email.sender || "";
  $("#approval-portal-url").value = email.portal_url || "";
  // 通知渠道：企业微信、飞书（经审批连接器）与处理页地址。连接器链路配没配齐由后端如实报告。
  const channels = workflow.channels || {}, connector = data.connector || {};
  $("#approval-wecom-notify").checked = Boolean(channels.wecom);
  $("#approval-feishu-notify").checked = Boolean(channels.feishu);
  $("#approval-decision-url").value = channels.decision_url || "";
  $("#approval-connector-status").textContent = connector.configured
    ? "审批连接器链路已配置（地址、证书与两把密钥齐全）。企业微信账号在「用户管理」的“通知”里绑定；飞书按账号邮箱定位，不需要绑定。"
    : `审批连接器链路尚未配置，不能启用即时通讯通知或处理页：${(connector.errors || []).join("；") || "原因未知"}`;
  // 口令文件在不在由后端如实报告；这里只说明该做什么，不替它下结论。
  $("#approval-password-status").textContent = data.password_file_present
    ? "邮件口令文件已就绪。口令只在服务器的私有文件里，不进数据库。"
    : "邮件口令文件尚未就绪：在服务器主机上以 root 执行 stack.sh smtp-password 放入口令。在此之前邮件不会发出，原因列在下方。";
  // 级别名称：接口下发的可自定义列表。流程里出现、却不在列表里的名称（旧数据）补进来，打开页面时就有对应的选项。
  approvalLevelNames = (Array.isArray(workflow.level_names) ? workflow.level_names : []).slice();
  (workflow.levels || []).forEach(level=>{ if(level.name && !approvalLevelNames.includes(level.name)) approvalLevelNames.push(level.name); });
  $("#approval-level-name-new").value = "";
  renderApprovalLevels(workflow.levels || []);
  renderApprovalDeliveryProblems(data.delivery_problems || []);
  await loadApprovalRequests();
}
/* 账号的审批通知设置：邮箱、企业微信账号、偏好的通知方式。
   飞书按邮箱定位（2026-12-17 定）：系统用户和飞书用户靠账号的邮箱对上，核心把飞书通知按这个邮箱发出，不需要绑定；
   企业 SSO 登录的账号，邮箱来自身份服务。企业微信没有按邮箱找人的接口，仍靠一次性绑定码：管理员在这里生成绑定码
   发给本人，本人在自己的企业微信里向审批机器人发“绑定 <码>”，连接器回传后核心把账号记到这个用户上。
   账号上已有直接指定的飞书账号（旧数据里的绑定，或管理员手工填的）优先于邮箱，这里如实显示并提供清除。
   数据来自用户列表（/v1/admin/overview 的 users），保存经 PUT /v1/admin/users/<name>，绑定码经 POST …/im-binding。 */
function openUserNotifyDialog(user){
  document.querySelectorAll("dialog.report-dialog").forEach(existing=>existing.remove());
  const dialog=document.createElement("dialog");dialog.className="report-dialog";
  const heading=document.createElement("h3");heading.textContent=`审批通知设置 · ${user.username}`;
  const form=document.createElement("form");form.className="notify-form";
  const field=(labelText,input)=>{const label=document.createElement("label");label.textContent=labelText;label.append(input);return label;};
  const email=document.createElement("input");email.type="email";email.maxLength=254;email.value=user.email||"";email.placeholder="name@example.internal";
  const channel=document.createElement("select");
  Object.entries(notifyChannels).forEach(([value,text])=>{
    const option=document.createElement("option");option.value=value;option.textContent=text;option.selected=(user.notify_channel||"")===value;channel.append(option);
  });
  const bindingRow=(name,userField,labelText)=>{
    const box=document.createElement("div");box.className="binding-row";
    const status=document.createElement("span");status.textContent=`${labelText}账号：${user[userField]?`已绑定 ${user[userField]}`:"未绑定"}`;
    const code=document.createElement("code");code.className="binding-code";
    const generate=actionButton("生成绑定码",async()=>{
      try{
        const binding=await api(`/v1/admin/users/${encodeURIComponent(user.username)}/im-binding`,{method:"POST",json:{channel:name}});
        code.textContent=`绑定码 ${binding.code}（${clockText(binding.expires_at)} 前有效）。请 ${user.username} 在${labelText}里向审批机器人发送：绑定 ${binding.code}`;
        toast(`绑定码已生成：${binding.code}`);
      }catch(err){ toast(err.message); }
    });
    const clear=actionButton("清除绑定",async()=>{
      try{
        await api(`/v1/admin/users/${encodeURIComponent(user.username)}`,{method:"PUT",json:{[userField]:""}});
        user[userField]="";status.textContent=`${labelText}账号：未绑定`;toast("已清除绑定");
      }catch(err){ toast(err.message); }
    });
    box.append(status,code,generate,clear);
    return box;
  };
  /* 飞书按账号邮箱定位：这一行写明按哪个邮箱定位，没有绑定码；邮箱一改，文字跟着变。 */
  const feishuRow=()=>{
    const box=document.createElement("div");box.className="binding-row";
    const status=document.createElement("span");
    const clear=actionButton("清除",async()=>{
      try{
        await api(`/v1/admin/users/${encodeURIComponent(user.username)}`,{method:"PUT",json:{feishu_userid:""}});
        user.feishu_userid="";show();toast("已清除，飞书改按邮箱定位");
      }catch(err){ toast(err.message); }
    });
    const show=()=>{ status.textContent=user.feishu_userid
      ? `飞书账号：已直接指定 ${user.feishu_userid}（清除后改按邮箱定位）`
      : `飞书：按邮箱 ${email.value.trim()||"（还没有填写）"} 定位`;
      clear.hidden=!user.feishu_userid; };                  // 只有存在直接指定的账号时才有“清除”可点
    show();
    email.addEventListener("input",()=>{ if(!user.feishu_userid) show(); });
    box.append(status,clear);
    return box;
  };
  form.append(field("邮箱（飞书通知按它定位到人；邮件通知也发到这里）",email),bindingRow("wecom","wecom_userid","企业微信"),
              feishuRow(),field("审批通知方式",channel));
  const actions=document.createElement("div");actions.className="report-actions";
  const cancel=document.createElement("button");cancel.type="button";cancel.className="secondary";cancel.textContent="取消";cancel.onclick=()=>dialog.close();
  const save=document.createElement("button");save.type="submit";save.className="primary";save.textContent="保存";
  actions.append(cancel,save);
  form.addEventListener("submit",async event=>{
    event.preventDefault();save.disabled=true;
    try{
      await api(`/v1/admin/users/${encodeURIComponent(user.username)}`,{method:"PUT",json:{email:email.value.trim(),notify_channel:channel.value}});
      toast("通知设置已保存");dialog.close();await loadAdmin();
    }catch(err){ toast(err.message);save.disabled=false; }
  });
  dialog.append(heading,form,actions);
  dialog.addEventListener("close",()=>dialog.remove());
  document.body.append(dialog);dialog.showModal();
}
/* 审批方式的下拉框与说明：选项、名称、顺序都来自 /v1/admin/effective-policy，页面里不写死。 */
function renderApprovalProviders(policy){
  const select = $("#outbound-provider"); if(!select) return;
  const effective = state.effectivePolicy || {};
  select.replaceChildren();
  (effective.approval_provider_order || []).forEach(value=>{
    const option = document.createElement("option"); option.value = value;
    option.textContent = (effective.approval_providers || {})[value] || value;
    // 本地审批被平台安全策略禁用（生产模式）时置灰：与后端的拒绝一致。
    if(value === "local") option.disabled = !policy || !policy.local_approval_allowed;
    select.append(option);
  });
  if(policy) select.value = policy.approval_provider;
  renderApprovalProviderNote();
}
function renderApprovalProviderNote(){
  const note = $("#outbound-provider-note"); if(!note) return;
  const summary = (((state.effectivePolicy || {}).directions || {}).outbound || {}).approval;
  const flow = summary && summary.provider === $("#outbound-provider").value ? summary.workflow : null;
  note.textContent = flow
    ? `${flow.name || "未命名流程"} · ${flow.level_count} 级${flow.ready ? "" : " · 流程未启用或没有级别，外发申请会被隔离"}`
    : "";
}
function approvalRuleText(policy,channel){const approval=channel.approval;if(!approval)return "不需要审批";const base=`${approval.provider_label||(policy.approval_providers||{})[approval.provider]||approval.provider}（${approval.timeout_label}内处理）`;const flow=approval.workflow;return flow?`${base} · ${flow.name||"未命名流程"} · ${flow.level_count} 级${flow.ready?"":" · 流程未启用或没有级别，外发申请会被隔离"}`:base;}
$("#approval-level-add")?.addEventListener("click", ()=>{
  const levels = $("#approval-levels");
  // 新加的级别预先选中第一个还没用到的名称；都用上了就先去添加名称
  const unused = approvalLevelNames.find(name => !approvalLevelNamesInUse().includes(name));
  if(!unused){ toast("级别名称都用上了：先在“级别名称”里添加一个"); $("#approval-level-name-new")?.focus(); return; }
  const row = approvalLevelRow({name: unused}, levels.querySelectorAll(".approval-level").length);
  levels.append(row);
  refreshApprovalLevelNames();
  row.querySelector(".approval-level-approvers")?.focus();
});
$("#approval-level-name-add")?.addEventListener("click", addApprovalLevelName);
$("#approval-level-name-new")?.addEventListener("keydown", event=>{ if(event.key === "Enter"){ event.preventDefault(); addApprovalLevelName(); } });
$("#approval-flow-form")?.addEventListener("submit", async event=>{
  event.preventDefault();
  const field = id => $(id);
  const levels = [...document.querySelectorAll("#approval-levels .approval-level")].map(row=>({
    name: (row.querySelector(".approval-level-name").selectedOptions[0] || {}).value || "",
    approvers: [...row.querySelector(".approval-level-approvers").selectedOptions].map(option=>option.value)
  }));
  const payload = {
    enabled: field("#approval-flow-enabled").checked, name: field("#approval-flow-name").value,
    remind_after_minutes: Number(field("#approval-remind-after").value || 0),
    remind_repeat_minutes: Number(field("#approval-remind-repeat").value || 0),
    levels, level_names: approvalLevelNames.slice(),
    portals: approvalPortalSwitches.reduce((all, item) => { all[item.zone] = item.input.checked; return all; }, {}),
    channels: {wecom: field("#approval-wecom-notify").checked, feishu: field("#approval-feishu-notify").checked,
               decision_url: field("#approval-decision-url").value.trim()},
    email: {notify: field("#approval-email-notify").checked, host: field("#approval-smtp-host").value,
            port: Number(field("#approval-smtp-port").value || 587), security: field("#approval-smtp-security").value,
            username: field("#approval-smtp-username").value, sender: field("#approval-smtp-sender").value,
            portal_url: field("#approval-portal-url").value}
  };
  const status = $("#approval-flow-status");
  status.textContent = "正在保存…";
  status.className = "";
  const button = event.submitter || event.target.querySelector('button[type="submit"]');
  button.disabled = true;
  try{
    await api("/v1/admin/approval-workflow", {method:"PUT", json:payload});
    status.textContent = "审批流程已保存。新的申请按新流程审批，进行中的申请不受影响。";
    toast("审批流程已保存");
    // 审批方式的下拉框与“当前生效的策略”表都随流程变化：整页重新读取接口。
    await loadAdmin();
    await loadApprovalFlow();
  }catch(err){
    // 后端一次给出全部原因；逐条显示在保存按钮旁边，不靠一闪而过的提示。没保存成时用错误色，和“已保存”区分开。
    status.textContent = `没有保存：${err.message}`;
    status.className = "is-error";
    toast(err.message);
  }finally{ button.disabled = false; }
});
$("#outbound-provider")?.addEventListener("change", ()=>renderApprovalProviderNote());
$("#outbound-resubmit-cancel")?.addEventListener("click", cancelResubmit);

/* ---- 敏感内容关键词（管理台「审批流程」页，仅平台管理员）：存在数据库里，经 /v1/admin/sensitive-keywords 读写。
   保存即生效、不计入配置指纹。内置规则、扫描范围与各项上限都来自接口，页面不写死。 ---- */
async function loadSensitiveKeywords(){
  if(!$("#sensitive-keywords-form")) return;
  let data;
  try{ data = await api("/v1/admin/sensitive-keywords"); }
  catch(err){ toast(err.message); return; }
  $("#sensitive-keywords").value=(data.keywords||[]).join("\n");
  const rules=$("#sensitive-builtin-rules");
  if(rules){
    const limits=data.limits||{};
    rules.textContent="始终检查的内置规则："+(data.builtin||[]).map(rule=>rule.label).join("、")
      +"。"+(data.scan_limit?`只检查文本类文件开头的 ${data.scan_limit}；`:"")
      +(limits.keywords?`最多 ${limits.keywords} 个关键词，每个 ${limits.min_length} 到 ${limits.max_length} 个字符。`:"")
      +"未命中只说明没撞上规则，不等于内容安全。";
  }
}
$("#sensitive-keywords-form")?.addEventListener("submit",async event=>{
  event.preventDefault();
  const status=$("#sensitive-keywords-status"), button=event.submitter;
  const keywords=$("#sensitive-keywords").value.split("\n").map(line=>line.trim()).filter(Boolean);
  if(status) status.textContent="正在保存…";
  if(button) button.disabled=true;
  try{
    const result=await api("/v1/admin/sensitive-keywords",{method:"PUT",json:{keywords}});
    $("#sensitive-keywords").value=(result.keywords||[]).join("\n");        // 规范化之后的（去空白、去重）
    if(status) status.textContent=`已保存 ${(result.keywords||[]).length} 个关键词，对新发起的审批生效。`;
    toast("敏感内容关键词已保存");
  }catch(err){ if(status) status.textContent=err.message; }
  finally{ if(button) button.disabled=false; }
});
