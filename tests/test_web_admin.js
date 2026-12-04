const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const code = fs.readFileSync(`${__dirname}/../src/sfss/web/app.js`, 'utf8');
const elements = new Map();
const selector = {options: ['clamav,yara','clamav','yara','mock','mock,yara','mock,clamav','mock,clamav,yara'].map(value=>({value})),value:''};
elements.set('#config-scanners',selector);
for(const id of ['#clamav-database-version','#clamav-update-status','#clamav-update-log','#clamav-database-update','#clamav-version-refresh','#clamav-database-upload','#clamav-database-file','#clamav-database-upload-form','#config-clam-max-files','#config-clam-max-files-current'])elements.set(id,{});
const context = {$:id=>elements.get(id),Date,document:{hidden:false,addEventListener:()=>{}},state:{globalAdmin:true},setTimeout:()=>{},clearTimeout:()=>{}};
vm.createContext(context);
vm.runInContext(code.slice(code.indexOf('let clamavUpdateTimer='), code.indexOf('$("#security-config-form")')), context);
context.configureScannerSelector({environment:'production',scanners:'yara,clamav'});
assert.equal(selector.value,'clamav,yara');
assert.deepEqual(selector.options.filter(o=>!o.disabled).map(o=>o.value),['clamav,yara','clamav']);
context.configureScannerSelector({environment:'development',scanners:'mock'});
assert.equal(selector.value,'mock');
assert(selector.options.every(o=>!o.disabled));
const version={status:'ok',engine_version:'1.5.4',database_version:'28087',database_date:'2026-08-09'};
context.renderClamavDatabase({version,update:{available:true,status:'running',log:'Checking signatures'}});
assert.equal(elements.get('#clamav-database-update').disabled,true);
assert.match(elements.get('#clamav-database-version').textContent,/28087/);
context.renderClamavDatabase({version,update:{available:true,status:'failed',error:'CDN denied',log:'<script>unsafe()</script>'}});
assert.equal(elements.get('#clamav-database-update').disabled,false);
assert.match(elements.get('#clamav-update-status').textContent,/CDN denied/);
assert.equal(elements.get('#clamav-update-log').textContent,'<script>unsafe()</script>');
context.renderClamavDatabase({version,update:{available:false,error:'updater unavailable'}});
assert.equal(elements.get('#clamav-database-update').disabled,true);
let interval;
// 页面可见时的自动刷新周期（异步扫描结论需要自动出现）。静态断言周期值，
// 避免执行整段文件（历史上用 lastIndexOf('setInterval(') 切片，新增代码后会拖进大量 DOM 绑定）。
const refresh = code.match(/setInterval\(\(\)=>\{[\s\S]*?\},(\d+)\);/);
assert.ok(refresh, 'page auto-refresh interval must be registered');
interval = Number(refresh[1]);
assert.equal(interval,300000);
console.log('Admin UI: selector policy, update status/error/log rendering and five-minute refresh OK');
const scanContext={scannerNames:{},statusNames:{released:'已放行'},outboundStatusNames:{},document:{createElement:()=>({})},actionButton:(label,handler)=>({label,handler}),openEvidenceDialog:(title,lines)=>{scanContext.lines=lines;}};
vm.createContext(scanContext);
vm.runInContext(code.slice(code.indexOf('const scannerNames='),code.indexOf('function openEvidenceDialog(')),scanContext);
const actions=[];
scanContext.appendScanReason({append(...items){actions.push(...items);}},{id:'clean-1',filename:'safe.txt',state:'released',updated_at:100,type_known:1,scan_detail:'[{"scanner":"clamav","status":"clean","detail":"stream: OK"}]'});
assert.equal(actions[0].label,'扫描详情');actions[0].handler();assert.match(scanContext.lines.join('\n'),/stream: OK/);assert.doesNotMatch(scanContext.lines.join('\n'),/未记录明确原因/);
console.log('Scan UI: clean released files expose actual scanner details OK');

context.configureClamavLimit({clamav_policy_available:true,clamav_max_files:50000,clamav_max_files_current:10000,clamav_restart_required:true});
assert.equal(elements.get('#config-clam-max-files').value,50000);
assert.match(elements.get('#config-clam-max-files-current').textContent,/10000.*50000/);
context.configureClamavLimit({clamav_policy_available:false});
assert.equal(elements.get('#config-clam-max-files').disabled,true);
console.log('Admin UI: current vs pending ClamAV file limit and restart guidance OK');

const nav={state:{rolePermissions:{admin_pages:[],can_transfer:1,capabilities:['inbound_upload','inbound_download']}},
  currentZone:'green',zoneCatalog:[{id:'green',capabilities:['inbound_upload']},{id:'red',capabilities:['inbound_download']}],
  ADMIN_PAGES:new Set(['zone-mgmt']),inboundAvailable:()=>true,outboundAvailable:()=>false};
vm.runInNewContext(code.slice(code.indexOf('function transferAllowed('),code.indexOf('function refreshNav(')),nav);
const pages=['dashboard','zones','zone-mgmt','transfer-upload','transfer-submit','transfer-download'];
assert.deepEqual(pages.filter(nav.pageVisible),['transfer-upload']);
nav.currentZone='red';
assert.deepEqual(pages.filter(nav.pageVisible),['transfer-download']);
nav.state.rolePermissions={admin_pages:['*'],can_transfer:0};
assert.deepEqual(pages.filter(nav.pageVisible),['dashboard','zones','zone-mgmt']);

// 逗号运算符陷阱守卫：for(const x of ("a","b")) 只会迭代最后一个字符串（逐字符），
// 曾经两次造成运行时 SyntaxError（loadPage 的页面判断、内容类型抽屉的表单重置）。
{
  const offenders = [...code.matchAll(/for\s*\(\s*(?:const|let|var)\s+\w+\s+of\s*\(\s*["'`][^\n]*?\s*,\s*["'`]/g)];
  assert.deepEqual(offenders.map(m => m[0]), [], 'for-of 头部不允许括号包裹的逗号表达式（请用数组）');
  // 条件里的 `a==="x","y"` 同类陷阱
  const cond = [...code.matchAll(/if\s*\(\s*[^(){};]*?===\s*["'`][^"']*["'`]\s*,\s*["'`][^(){};]*?\)\s*\{/g)];
  assert.deepEqual(cond.map(m => m[0]), [], 'if 条件里不允许逗号表达式拼接的字符串字面量');
  // SSO 可用性探测必须带 ?probe=1：服务端据此只回答“是否启用”，不登记待完成登录、不写审计
  assert.match(code, /fetch\("\/v1\/auth\/sso\/login\?probe=1",\s*\{\s*redirect:\s*"manual"\s*\}\)/,
    'SSO availability probe must use ?probe=1');
  console.log('Static guard: no comma-operator traps in for-of/if headers OK');
}

// 内容类型白名单：仅平台管理员可见可用。在假 DOM 里执行真实的 loadContentTypes 与抽屉处理器
// （上一版的两处界面缺陷——抽屉带 hidden 表现为“页面变灰”、for-of 逗号陷阱——Python 测试全绿，
// 到真实浏览器才暴露，所以这里按行为断言而不只做正则）。
(async () => {
  const html = fs.readFileSync(`${__dirname}/../src/sfss/web/index.html`, 'utf8');
  const makeEl = () => ({hidden:false, value:'', textContent:'', children:[],
    replaceChildren(){this.children=[];}, append(...items){this.children.push(...items);}, focus(){}});
  const els = new Map();
  const get = id => { if(!els.has(id)) els.set(id, makeEl()); return els.get(id); };
  const calls=[], toasts=[], opened=[], closed=[], handlers={};
  const plain = value => JSON.parse(JSON.stringify(value));   // vm 是另一个 realm，先归一化再比较
  let confirmed=false, reply, putReply, failure=null;
  const ctx = {$:get, state:{globalAdmin:1}, document:{createElement:()=>makeEl()},
    api:async (path,options={})=>{ const method=options.method||'GET';
      calls.push({path,method,json:options.json}); if(failure) throw failure; return method==='GET'?reply:putReply; },
    toast:message=>toasts.push(message), confirm:()=>confirmed,
    openDrawer:id=>opened.push(id), closeDrawer:id=>closed.push(id)};
  get('#content-type-add-btn').addEventListener=(type,fn)=>{handlers.add=fn;};
  get('#content-type-save').addEventListener=(type,fn)=>{handlers.save=fn;};
  const line = marker => code.slice(code.indexOf(marker), code.indexOf('\n', code.indexOf(marker)));
  vm.createContext(ctx);
  vm.runInContext(['function cell(', 'function actionButton('].map(line).join('\n') + '\n' +
    code.slice(code.indexOf('async function loadContentTypes(){'), code.indexOf('async function loadStorageMgmt(){')), ctx);
  const fill = values => { for(const [id,value] of Object.entries(values)) get(id).value=value; };
  const form = {'#ctype-label':'PKCS#12 密钥库','#ctype-media-type':'  Application/X-PKCS12 ',
                '#ctype-magic-hex':'30 82 0f','#ctype-extension':'.P12'};
  const builtin = ['application/pdf','application/zip','application/gzip','image/png','image/jpeg','application/x-elf']
    .map(media_type=>({media_type,extension:'',label:media_type}));
  const der = {media_type:'application/x-x509-ca-cert',extension:'.crt',magic_hex:'3082',label:'DER X.509 证书'};

  // 非平台管理员（后端布尔是 SQLite 的 0，也兼容 false）：整块隐藏、不发请求、抽屉打不开
  for(const flag of [0, false]){
    ctx.state.globalAdmin=flag; calls.length=0; opened.length=0;
    await ctx.loadContentTypes(); handlers.add(); await handlers.save();
    assert.equal(get('#content-type-panel').hidden, true, `global_admin=${flag}: panel hidden`);
    assert.equal(calls.length, 0, `global_admin=${flag}: no whitelist request`);
    assert.equal(opened.length, 0, `global_admin=${flag}: drawer must not open`);
  }
  assert.ok(toasts.includes('仅平台管理员可添加自定义类型'));

  // 平台管理员（SQLite 的 1）：内置 + 自定义全部列出；仅自定义行带删除
  ctx.state.globalAdmin=1; reply={builtin,custom:[der]}; calls.length=0;
  await ctx.loadContentTypes();
  let rows=get('#content-type-rows').children;
  assert.equal(get('#content-type-panel').hidden, false);
  assert.deepEqual(calls.map(c=>[c.path,c.method]), [['/v1/admin/content-types','GET']]);
  assert.equal(rows.length, 7);
  rows.slice(0,6).forEach(row=>{ assert.equal(row.children[4].textContent,'内置'); assert.equal(row.children[5].textContent,'—'); });
  assert.equal(rows[6].children[4].textContent,'自定义');

  // 删除：未确认不发请求；确认后只移除该条并刷新
  putReply={restart_required:false};
  calls.length=0; confirmed=false; toasts.length=0;
  await rows[6].children[5].children[0].onclick();
  assert.equal(calls.length, 0, 'delete requires confirmation');
  confirmed=true;
  await rows[6].children[5].children[0].onclick();
  assert.deepEqual(calls.map(c=>c.method), ['PUT','GET']);
  assert.deepEqual(plain(calls[0].json), {custom_types:[]});
  assert.equal(toasts.at(-1), '已删除');

  // 新增：打开抽屉时清空表单；保存时归一化大小写/空白并保留已有条目；生产模式提示重封指纹
  fill(form); calls.length=0; opened.length=0; closed.length=0; toasts.length=0;
  reply={builtin,custom:[der]}; putReply={restart_required:true};
  handlers.add();
  assert.deepEqual(opened, ['content-type-form']);
  assert.equal(get('#ctype-media-type').value, '', 'opening the drawer resets the form');
  fill(form);
  await handlers.save();
  assert.equal(calls[0].method, 'PUT');
  assert.deepEqual(plain(calls[0].json), {custom_types:[der,
    {media_type:'application/x-pkcs12',extension:'.p12',magic_hex:'30820f',label:'PKCS#12 密钥库'}]});
  assert.match(toasts.at(-1), /重封指纹/);
  assert.deepEqual(closed, ['content-type-form']);

  // 必填校验不发请求；后端拒绝（如冒充内置类型）时提示服务端原因且抽屉保持打开供修正
  fill({...form,'#ctype-label':''}); calls.length=0;
  await handlers.save();
  assert.equal(calls.length, 0); assert.equal(toasts.at(-1), '说明、媒体类型、魔数为必填');
  const rejected=new Error('media_type application/pdf 已由内置类型覆盖，不可重复定义');
  failure=rejected;
  fill({...form,'#ctype-media-type':'application/pdf','#ctype-magic-hex':'2550'}); closed.length=0; calls.length=0;
  await handlers.save();
  failure=null;
  assert.equal(calls.length, 1);
  assert.equal(toasts.at(-1), rejected.message);
  assert.equal(closed.length, 0, 'drawer stays open after a rejected save');

  // 结构守卫：抽屉不带 hidden（带 hidden 时叠着遮罩却永远不显示）；白名单区块含“添加”按钮整体包在 panel 内
  const drawers=[...html.matchAll(/<[a-z]+[^>]*class="xt-drawer"[^>]*>/g)].map(m=>m[0]);
  assert.ok(drawers.length>=7);
  drawers.forEach(tag=>assert.doesNotMatch(tag, /\bhidden\b/, 'drawer must not carry the hidden attribute'));
  assert.match(drawers.find(tag=>tag.includes('id="content-type-form"')), /^<aside /);
  // 白名单区块必须在「传输配置」section 内且默认 hidden。它曾被插在 section 之外：
  // 不属于任何 .page，于是对所有用户常驻显示在内容区（普通用户永远不会触发 loadContentTypes 去隐藏它）。
  const sectionStart=html.indexOf('<section id="page-system-config"'), sectionEnd=html.indexOf('</section>', sectionStart);
  const panelStart=html.indexOf('<div id="content-type-panel"');
  assert.ok(sectionStart>0 && panelStart>sectionStart, 'content type panel must be placed inside #page-system-config');
  assert.match(html.slice(panelStart, html.indexOf('>', panelStart)+1), /\bhidden\b/, 'content type panel must be hidden by default');
  let depth=0, panelEnd=-1;
  for(const m of html.slice(panelStart, sectionEnd).matchAll(/<\/?div\b/g)){
    depth+=m[0]==='<div'?1:-1; if(depth===0){panelEnd=panelStart+m.index; break;}
  }
  assert.ok(panelEnd>panelStart, 'content type panel must be closed inside #page-system-config (not straddle the section end)');
  const button=html.indexOf('id="content-type-add-btn"');
  assert.ok(button>panelStart && button<panelEnd, 'add button must live inside the panel');
  console.log('Content type allowlist UI: platform-admin only, drawer add/save/delete, structure guards OK');
})().catch(error => { console.error(error); process.exitCode=1; });

// ---- 登录页与账号管理（SSO 部署）----
// SSO 可用时默认只引导 SSO：账号口令框隐藏，经“应急登录”手动切换后才出现；登录页不出现开发账号提示。
// 普通账号用登录框登录被拒（403 sso_required）时提示改用 SSO；管理台不提供创建本地账号和设置口令的操作。
(async () => {
  const html = fs.readFileSync(`${__dirname}/../src/sfss/web/index.html`, 'utf8');
  assert.doesNotMatch(html, /开发测试账号|本地兜底管理员/, 'the login page must not advertise development credentials');
  assert.match(html, /<h1>安全跨域，<br>数据有序流转。<\/h1>/);
  assert.match(html, /统一管理跨区域文件传输，让每一次数据交换安全、可控、可追溯。/);
  assert.match(html, /<strong>区域隔离 · 策略管控 · 安全审批 · 全程审计<\/strong>/);
  assert.match(html, /<div id="local-login" hidden>/, 'the password form is hidden until the user switches to it');
  assert.match(code, /response\.status===403 && path==="\/v1\/auth\/login"/);
  assert.match(code, /\{sso_required:"请使用企业 SSO 登录", admin_entrance_only:"管理员请从管理台登录"\}\[data\.code\]/);
  assert.match(code, /if\(err\.ssoRequired\) showLocalLogin\(false\)/);

  const elements = new Map(), handlers = {}, ready = [];
  const login = {$:id => { if(!elements.has(id)) elements.set(id, {hidden:false, focus(){}, addEventListener(type, listener){ handlers[id] = listener; }});
                               return elements.get(id); },
    state:{}, portal:"admin", fetch:async () => ({status:200}), document:{addEventListener:(type, listener) => ready.push(listener)}};
  vm.createContext(login);
  vm.runInContext(code.slice(code.indexOf('let ssoLoginAvailable='), code.indexOf('function showApp(){')), login);
  await ready[0]();
  assert.equal(elements.get('#sso-login').hidden, false);
  assert.equal(elements.get('#sso-hint').hidden, false);
  assert.equal(elements.get('#local-login').hidden, true, 'an SSO deployment hides the password form by default');
  assert.equal(elements.get('#sso-switch-local').hidden, false);
  handlers['#sso-switch-local']();                                  // 手动切换后才出现
  assert.equal(elements.get('#local-login').hidden, false);
  assert.equal(elements.get('#sso-switch-local').hidden, true);
  login.showLocalLogin(false);                                       // 被提示改用 SSO 后回到默认引导
  assert.equal(elements.get('#local-login').hidden, true);
  assert.equal(elements.get('#sso-switch-local').hidden, false);
  for(const zone of ['green', 'red']) {                               // 数据区门户不提供账号口令输入，也不显示切换开关
    login.portal = zone; login.showLocalLogin(true);
    assert.equal(elements.get('#local-login').hidden, true, zone);
    assert.equal(elements.get('#sso-switch-local').hidden, true, zone);
  }
  login.portal = 'admin'; login.showLocalLogin(true);
  assert.equal(elements.get('#local-login').hidden, false);
  login.fetch = async () => ({status:404});                          // 未启用 SSO 的部署：登录框直接可用
  await ready[0]();
  assert.equal(elements.get('#local-login').hidden, false);
  assert.equal(elements.get('#sso-login').hidden, true);
  assert.equal(elements.get('#sso-switch-local').hidden, true);
  login.applyAuthBackend('oidc');
  assert.equal(elements.get('#user-add-btn').hidden, true, 'an SSO deployment cannot create local accounts from the console');
  login.applyAuthBackend('local');
  assert.equal(elements.get('#user-add-btn').hidden, false);

  const label = {hidden:false}, input = {hidden:false, required:true, value:'typed'};
  const fields = {'user-form-desc':{textContent:''}, 'user-form-password-label':label, 'user-form-password':input};
  const drawer = {state:{authBackend:'oidc'}, editing:{user:'wangwei1'}, roleById:() => ({principal_type:'human'}),
    document:{getElementById:id => fields[id]}};
  vm.createContext(drawer);
  vm.runInContext(code.slice(code.indexOf('function updateRoleDescription('),
                             code.indexOf('document.getElementById("user-form-role")?.addEventListener')), drawer);
  drawer.updateRoleDescription('user');
  assert.deepEqual([label.hidden, input.required, input.value], [true, false, ''], 'an SSO deployment must not offer a password field');
  drawer.state.authBackend = 'local';
  drawer.updateRoleDescription('user');
  assert.equal(label.hidden, false, 'a local deployment keeps the password field');
  assert.match(code, /user\.local_account===1\|\|user\.local_account===true/, 'the emergency administrator is recognised from the integer flag');
  console.log('Login and account UI: SSO-first sign-in, hidden password form, no development credentials, no console password management in SSO deployments OK');
})().catch(error => { console.error(error); process.exitCode = 1; });
