/* SFSS 控制台 — 防火墙风格区域模型 + 侧边导航
 *
 * 区域模型与防火墙一致：
 *   - 区域（zone）是信任边界，由接入网关的 mTLS 证书决定，客户端不能自报；
 *   - 通道（channel）是区域间的显式放行规则，默认拒绝；
 *   - 当前接入区域只展示该区域被允许的操作（类似防火墙按接口组织规则）。
 * 区域清单、通道、显示文字全部来自后端接口（/v1/me 的 zones/labels、/v1/admin/effective-policy），前端不写死任何数据。
 */
const $ = (selector) => document.querySelector(selector);
const portal = location.pathname.split("/")[1] || "combined";
const state = { rolePermissions: { admin_pages: [], can_approve: false, can_transfer: true, capabilities: [] }, token: sessionStorage.getItem("sfss_token") || "", cookieSession: false, user: "", globalAdmin: false, approver: false, deploymentMode: "combined", page: "dashboard", objectCursor: null, outboundCursor: null, objectCount: 0, outboundCount: 0, objectLoading: false, outboundLoading: false, objectRefreshPending: false, outboundRefreshPending: false, sessionGeneration: 0 };
// 显示文字（状态、能力、审计动作、扫描器名、页面名……）不再写在前端：登录后由 /v1/me 的 labels 下发，
// 后端 src/sfss/labels.py 是唯一来源。下面的变量只是装载位置。
let statusNames = {}, outboundStatusNames = {}, actionNames = {};
let zoneNames = {}, capabilityNames = {}, kindNames = {}, zoneSourceNames = {}, zoneHealthNames = {};
let pageNames = {}, modeNames = {}, directionNames = {}, scannerNames = {}, scannerDetailNames = {};
let auditOutcomes = {}, auditPlaces = {}, objectStateOrder = [], outboundStateOrder = [];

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
    outbound_state_order:outboundStateOrder} = labels);
}
function applyServerDirectory(me){
  applyLabels(me.labels); applyServerZones(me.zones);
  state.portalTitles=me.portal_titles||{}; applyPortalLayout();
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
  "storage-mgmt":       { eyebrow:"SYSTEM",     title:"存储管理",         subtitle:"S3 载荷存储配置" },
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
  if(!response.ok){ let data={}; try{data=await response.json()}catch{} throw new Error(data.error || `请求失败 (${response.status})`); }
  return response.status===204 ? null : response.json();
}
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
function logout(){ state.sessionGeneration++; state.token=""; state.cookieSession=false; state.user=""; state.globalAdmin=false; state.approver=false; sessionStorage.removeItem("sfss_token"); showLogin(); }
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
  try{ const result=await api("/v1/auth/login",{method:"POST",json:{username:$("#username").value,password:$("#password").value}}); state.sessionGeneration++;clearLoginForm(); state.token=result.token||"";state.cookieSession=result.session_transport==="cookie";if(state.token)sessionStorage.setItem("sfss_token",state.token);else sessionStorage.removeItem("sfss_token"); const me=await api("/v1/me");applyAuthBackend(me.auth_backend);state.user=me.username;state.globalAdmin=me.global_admin;state.approver=Boolean(me.approver);state.deploymentMode=me.deployment_mode||"combined";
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
    else if(page==="zones"){ await loadZonesPage(); }
    else if(page==="zone-mgmt"){ await loadZoneMgmt(); }
    else if(page==="policy-mgmt"){ await loadPolicyMgmt(); }
    else if(page==="wecom-mgmt"){ await loadWecomMgmt(); }
    else if(page==="governance-scanners"){ void loadClamavDatabase(); await loadAdmin(); }
    else if(page==="storage-mgmt"){ await loadStorageMgmt(); }
    else if(page==="system-config"){ void loadContentTypes(); }
    else if(page==="user-mgmt"||page==="role-mgmt"){ await loadAdmin(); void loadRoles(); }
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
    if(outboundOn) try{outboundPolicy=await api("/v1/admin/outbound-policy");$("#outbound-enabled").checked=Boolean(outboundPolicy.enabled);const localOption=$("#outbound-provider").querySelector('option[value="local"]');localOption.disabled=!outboundPolicy.local_approval_allowed;$("#outbound-provider").value=outboundPolicy.approval_provider;$("#outbound-approval-hours").value=outboundPolicy.approval_timeout_hours;$("#outbound-download-hours").value=outboundPolicy.download_ttl_hours;document.querySelectorAll(".outbound-class").forEach(input=>input.checked=outboundPolicy.allowed_classifications.includes(input.value));}catch{}
    let networkPolicy=null;
    try{networkPolicy=await api("/v1/admin/network-policy");$("#inbound-cidrs").value=networkPolicy.inbound_upload_cidrs.join("\n");$("#outbound-cidrs").value=networkPolicy.outbound_upload_cidrs.join("\n");}catch{}
    try{state.effectivePolicy=await api("/v1/admin/effective-policy");}catch{state.effectivePolicy=null;}
    renderPolicyRules(state.effectivePolicy);
    let accessPolicy=null;
    try{accessPolicy=await api("/v1/admin/access-policy");}catch{}
    renderAccessPolicy(accessPolicy);
    const summary=$("#state-summary");summary.replaceChildren();(objectStateOrder.length?objectStateOrder:Object.keys(statusNames)).forEach(key=>{const label=statusNames[key]||key;const item=document.createElement("div");item.className="state-item";const name=document.createElement("span");name.textContent=`${directionNames.inbound||"inbound"} · ${label}`;const count=document.createElement("strong");count.textContent=data.states[key]||0;item.append(name,count);summary.append(item);});(outboundStateOrder.length?outboundStateOrder:Object.keys(outboundStatusNames)).forEach(key=>{const label=outboundStatusNames[key]||key;
    const countValue=data.outbound_states?.[key]||0;if(!countValue)return;const item=document.createElement("div");item.className="state-item";const name=document.createElement("span");name.textContent=`${directionNames.outbound||"outbound"} · ${label}`;const count=document.createElement("strong");count.textContent=countValue;item.append(name,count);summary.append(item);});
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
    const approvals=$("#admin-approval-rows");approvals.replaceChildren();(data.pending_approvals||[]).forEach(transfer=>{const tr=document.createElement("tr");const actions=document.createElement("td");actions.append(actionButton("证据",()=>showApprovalEvidence(transfer)));actions.append(actionButton("预览",()=>showOutboundPreview(transfer)));actions.append(actionButton("批准",()=>decideOutboundTransfer(transfer,true)));actions.append(actionButton("拒绝",()=>decideOutboundTransfer(transfer,false),true));tr.append(cell(transfer.filename),cell(transfer.classification||"—"),cell(transfer.uploader),cell(transfer.approval_expires_at?new Date(transfer.approval_expires_at*1000).toLocaleString():"—"),actions);approvals.append(tr);});
    const renderEvents=(rowsSelector,list)=>{const rows=$(rowsSelector);rows.replaceChildren();list.forEach(event=>{const tr=document.createElement("tr");tr.append(cell(new Date(event.timestamp*1000).toLocaleString()),cell(event.actor),cell(actionNames[event.action]||event.action),cell(auditOutcomes[event.outcome]||event.outcome),cell(zoneNames[event.source_zone]||auditPlaces[event.source_zone]||event.source_zone),cell(event.object_id?event.object_id.slice(0,8):"—"));const detail=cell("");detail.append(actionButton("查看原因 / 详情",()=>showAuditDetail(event)));tr.append(detail);rows.append(tr);});};
    renderEvents("#admin-event-rows",(data.events||[]).slice(0,8));
    try{const audit=await api("/v1/admin/audit");renderEvents("#admin-audit-rows",audit.events||[]);}catch(err){const rows=$("#admin-audit-rows");rows.replaceChildren();const hint=document.createElement("tr");const td=document.createElement("td");td.colSpan=7;td.textContent=`审计事件加载失败：${err.message}`;hint.append(td);rows.append(hint);}
  }catch(err){toast(err.message);}
}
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
      cell(approval?`${(policy.approval_providers||{})[approval.provider]||approval.provider}（${approval.timeout_label}内处理）`:"不需要审批"),
      cell(channel.download_ttl_hours?`放行后 ${channel.download_ttl_hours} 小时`:channel.retention_label||"—"),
      cell(list(channel.upload_source_cidrs),"cidr-list"),
      cell(channel.enabled?"启用":"关闭",channel.enabled?"status-enabled":"status-disabled"));
    rows.append(tr);
  }
  const updated=$("#policy-updated");
  if(updated) updated.textContent=policy.generated_at?`按实际配置生成于 ${new Date(policy.generated_at*1000).toLocaleTimeString()}`:"";
}
/* ---- 访问来源（只读）：管理台与统一入口的来源网段，记录在数据库里，只能在服务器上以 root 执行命令修改 ---- */
function renderAccessPolicy(policy){
  const rows=$("#access-policy-rows"), source=$("#access-policy-source"); if(!rows) return;
  rows.replaceChildren();
  if(!policy){ if(source) source.textContent="仅平台管理员可见"; rows.append(emptyRow(2,"仅平台管理员可以查看访问来源。")); return; }
  if(source) source.textContent=policy.recorded===true?"保存在数据库":"尚未写入数据库，当前使用部署时的初始值";
  const list=values=>Array.isArray(values)&&values.length?values.join(", "):"—";
  const add=(entry,networks)=>{const tr=document.createElement("tr");tr.append(cell(entry),cell(list(networks)));rows.append(tr);};
  add("管理台，以及统一入口的 /admin",policy.management_source_cidrs);
  if((policy.landing_green_cidrs||[]).length||(policy.landing_red_cidrs||[]).length){
    add("统一入口首页 · 导向绿区门户",policy.landing_green_cidrs);
    add("统一入口首页 · 导向红区门户",policy.landing_red_cidrs);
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
  const current=config.scanners.split(",").map(s=>s.trim()).filter(Boolean).sort().join(",");
  for(const option of select.options){
    const names=option.value.split(",");
    option.disabled=production&&(names.includes("mock")||!names.includes("clamav"));
    option.hidden=option.disabled;
    if(names.sort().join(",")===current)select.value=option.value;
  }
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
async function revokeUserSessions(username){if(!window.confirm(`撤销 ${username} 的全部人工会话？该用户必须重新登录。`))return;try{await api(`/v1/admin/users/${encodeURIComponent(username)}/revoke-sessions`,{method:"POST",json:{confirmation:username}});if(username===state.user){sessionStorage.removeItem("sfss_token");state.token="";showLogin();return;}toast("该用户的人工会话已全部撤销");await loadAdmin();}catch(err){toast(err.message);}}
$("#revoke-all-sessions").onclick=async()=>{const phrase=window.prompt("紧急操作会让所有人员立即重新登录。请输入：REVOKE ALL HUMAN SESSIONS");if(phrase!=="REVOKE ALL HUMAN SESSIONS")return;try{await api("/v1/admin/sessions/revoke-all",{method:"POST",json:{confirmation:phrase}});sessionStorage.removeItem("sfss_token");state.token="";showLogin();}catch(err){toast(err.message);}};
async function objectAction(object,action){if(action==="expire"&&!window.confirm(`让文件“${object.filename}”立即过期？`))return;try{await api(`/v1/admin/${object.direction||"objects"}/${object.id}/${action}`,{method:"POST"});toast(action==="rescan"?"重新扫描已提交":"对象已过期");await loadAdmin();}catch(err){toast(err.message);}}
async function decideOutboundTransfer(transfer,approved){const comment=window.prompt(approved?"审批意见（批准）":"拒绝原因",approved?"同意外发":"不符合外发策略");if(comment===null)return;try{await api(`/v1/outbound/${transfer.id}/decision`,{method:"POST",json:{approved,comment}});toast(approved?"外发已批准并放行至绿区":"外发已拒绝");await loadOutbound();if(state.globalAdmin)await loadAdmin();}catch(err){toast(err.message);}}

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
}
function showApprovalEvidence(transfer){
  const commitment=transfer.expected_sha256===undefined?"":transfer.expected_sha256===transfer.sha256?"已核验：上传者声明的哈希与最终文件一致":transfer.expected_sha256?"不一致：最终文件与上传时声明不同！":"未声明：上传者未承诺文件哈希";
  openEvidenceDialog("外发审批证据",[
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
  ].filter(Boolean));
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
async function multipartUpload(file,direction,progress,purpose){
  const key=`sfss-upload:${direction}:${state.user}:${file.name}:${file.size}:${file.lastModified}`;const zoneHeaders={"X-SFSS-Zone":direction==="inbound"?"green":"red"};let session;
  const saved=localStorage.getItem(key);
  if(saved){try{session=await api(`/v1/uploads/${saved}`,{headers:zoneHeaders});if(session.state!=="uploading")throw new Error("closed");}catch{localStorage.removeItem(key);session=null;}}
  if(!session){const payload={direction,filename:file.name,total_size:file.size};if(direction==="outbound"&&purpose)payload.purpose=purpose;session=await api("/v1/uploads",{method:"POST",headers:zoneHeaders,json:payload});localStorage.setItem(key,session.id);}
  const completed=new Set((session.parts||[]).map(part=>part.part_number));let next=1;let uploaded=session.received_bytes||0;progress(uploaded,file.size);
  async function worker(){while(true){const number=next++;if(number>session.part_count)return;if(completed.has(number))continue;const start=(number-1)*session.chunk_size;const part=file.slice(start,Math.min(file.size,start+session.chunk_size));const hash=await sha256Hex(part);await api(`/v1/uploads/${session.id}/parts/${number}`,{method:"PUT",body:part,headers:{...zoneHeaders,"Content-Type":"application/octet-stream","X-Part-SHA256":hash}});uploaded+=part.size;progress(uploaded,file.size);}}
  await Promise.all(Array.from({length:Math.min(4,session.part_count)},()=>worker()));
  const record=await api(`/v1/uploads/${session.id}/complete`,{method:"POST",headers:zoneHeaders});localStorage.removeItem(key);return record;
}
function uploadProgress(button,prefix){return(done,total)=>{const percent=Math.floor(done*100/total);button.textContent=`${prefix} ${percent}%`;};}
$("#upload-form")?.addEventListener("submit",async event=>{event.preventDefault();const file=$("#file-input").files[0];if(!file)return;const button=event.submitter||event.target.querySelector("button");button.disabled=true;try{$("#upload-result").textContent="正在上传…";toast("正在分片上传至隔离区…");await multipartUpload(file,"inbound",uploadProgress(button,"上传中"));event.target.reset();$("#upload-result").textContent="上传完成，扫描任务已提交。结果和原因会显示在下方文件列表。";toast("上传完成，扫描任务已提交");await loadObjects();}catch(err){$("#upload-result").textContent=`上传失败：${err.message}。可重新选择同一文件继续。`;toast(`${err.message}，可重新选择同一文件继续`);}finally{button.disabled=false;button.textContent="上传并扫描";}});
$("#outbound-upload-form")?.addEventListener("submit",async event=>{event.preventDefault();const file=$("#outbound-file").files[0];if(!file)return;const purpose=($("#outbound-purpose").value||"").trim();if(!purpose){toast("请填写外发用途，审批员将据此判断");return;}const button=event.submitter||event.target.querySelector("button");button.disabled=true;try{$("#outbound-upload-result").textContent="正在上传…";toast("正在从红区分片上传…");await multipartUpload(file,"outbound",uploadProgress(button,"上传中"),purpose);event.target.reset();$("#outbound-upload-result").textContent="外发申请已提交，结果和原因会显示在下方列表。";toast("外发申请已提交");await loadOutbound();}catch(err){$("#outbound-upload-result").textContent=`上传失败：${err.message}。可重新选择同一文件继续。`;toast(`${err.message}，可重新选择同一文件继续`);}finally{button.disabled=false;button.textContent="上传并发起审批";}});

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
    const small=document.createElement("small");small.textContent=transfer.sha256.slice(0,12)+"…";file.append(strong,small);
    const status=document.createElement("td");const badge=document.createElement("span");badge.className=`badge ${transfer.state}`;badge.textContent=outboundStatusNames[transfer.state]||transfer.state;status.append(badge);
    const actions=document.createElement("td");
    const canDecide=(portal==="combined"||portal==="admin")&&transfer.state==="pending_approval"&&(state.approver||state.globalAdmin);
    if(canDecide){actions.append(actionButton("批准",()=>decideOutboundTransfer(transfer,true)));actions.append(actionButton("拒绝",()=>decideOutboundTransfer(transfer,false),true));}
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
  try{const me=await api("/v1/me");state.cookieSession=!state.token;state.user=me.username;applyAuthBackend(me.auth_backend);state.globalAdmin=me.global_admin;state.approver=Boolean(me.approver);state.deploymentMode=me.deployment_mode||"combined";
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

// Refresh the visible page while visible so asynchronous scan verdicts appear after upload.
setInterval(()=>{
  if(document.hidden||(!state.token&&!state.cookieSession))return;
  if(state.page==="transfer-upload"&&state.objectCount<=100)void loadObjects();
  if(state.page==="transfer-submit"&&state.outboundCount<=100)void loadOutbound();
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
