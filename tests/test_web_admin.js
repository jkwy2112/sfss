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
// 关闭病毒扫描：只有部署明确授权（接口下发 allow_clamav_disable）时，去掉 ClamAV 的组合才可选；mock 在生产中始终不可选。
// 选项与说明的文字来自接口下发的词汇（labels.virus_scanning），页面里不写死。
const scannerNote = {textContent: ''};
elements.set('#config-scanners-note', scannerNote);
context.state = {globalAdmin: true, labels: {virus_scanning: {option: '关闭病毒扫描（只运行 YARA 规则）',
  option_hint: '本部署允许在管理台关闭病毒扫描。', scanner_status: '病毒扫描已关闭，病毒库更新不可用。'}}};
const byValue = Object.fromEntries(selector.options.map(option => [option.value, option]));
context.configureScannerSelector({environment: 'production', scanners: 'clamav,yara', allow_clamav_disable: false});
assert.deepEqual(['clamav,yara', 'clamav'], selector.options.filter(o => !o.disabled).map(o => o.value));   // 未授权：与以前一样
assert.equal([byValue.yara.hidden, byValue.yara.textContent, scannerNote.textContent].join('|'), 'true||');
context.configureScannerSelector({environment: 'production', scanners: 'clamav,yara', allow_clamav_disable: true});
assert.deepEqual(['clamav,yara', 'clamav', 'yara'], selector.options.filter(o => !o.disabled).map(o => o.value));
assert.equal([byValue.yara.hidden, byValue.yara.textContent, scannerNote.textContent, selector.value].join('|'),
  'false|关闭病毒扫描（只运行 YARA 规则）|本部署允许在管理台关闭病毒扫描。|clamav,yara');
context.configureScannerSelector({environment: 'development', scanners: 'yara', allow_clamav_disable: false});
assert.equal([byValue.yara.disabled, byValue.yara.textContent, scannerNote.textContent].join('|'), 'false|关闭病毒扫描（只运行 YARA 规则）|');
// 病毒扫描关闭时，页面上没有提示条；只有扫描器页面用接口下发的一句状态说明病毒库更新为什么不可用，并停用更新
context.state.virusScanning = false;
context.renderClamavDatabase({version: {status: 'ok', engine_version: '1.5.4', database_version: '28087', database_date: '2026-08-09'},
  update: {available: true, status: 'idle'}});
assert.deepEqual([elements.get('#clamav-update-status').textContent, elements.get('#clamav-database-update').disabled,
                  elements.get('#clamav-database-upload').disabled], ['病毒扫描已关闭，病毒库更新不可用。', true, true]);
context.state.virusScanning = true;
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
const scanContext={scannerDetailNames:{},statusNames:{released:'已放行'},outboundStatusNames:{},document:{createElement:()=>({})},actionButton:(label,handler)=>({label,handler}),openEvidenceDialog:(title,lines)=>{scanContext.lines=lines;}};
vm.createContext(scanContext);
vm.runInContext(code.slice(code.indexOf('function formatScanDetail('),code.indexOf('function openEvidenceDialog(')),scanContext);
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
  // （“添加通道规则”抽屉已随通道策略页改为只读而移除，现在是 6 个。）
  const drawers=[...html.matchAll(/<[a-z]+[^>]*class="xt-drawer"[^>]*>/g)].map(m=>m[0]);
  assert.ok(drawers.length>=6);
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

// ---- 上传来源白名单（「传输配置」）----
// app.js 一直保留着白名单的读取与保存代码，而表单在 2026-11 的导航改版里被从页面里删掉：
// 结果没有任何页面能设置允许上传的网段（默认只允许本机，所有人都上传不了），手册却写着在「传输配置」里设置。
(async () => {
  const html = fs.readFileSync(`${__dirname}/../src/sfss/web/index.html`, 'utf8');
  const sectionStart=html.indexOf('<section id="page-system-config"'), sectionEnd=html.indexOf('</section>', sectionStart);
  const formStart=html.indexOf('<form id="network-policy-form"');
  assert.ok(sectionStart>0 && formStart>sectionStart && formStart<sectionEnd,
    'the upload source allowlist form must live inside 传输配置 (#page-system-config)');
  const form=html.slice(formStart, html.indexOf('</form>', formStart));
  assert.match(form, /<textarea id="inbound-cidrs"/, 'green upload sources');
  assert.match(form, /<label data-outbound-only>红区[^<]*<textarea id="outbound-cidrs"/,
    'the outbound sources are hidden in deployments without outbound');
  assert.match(form, /type="submit">保存来源白名单<\/button>/);
  // 读取：传输配置加载时回填；保存：走 /v1/admin/network-policy（落库 network_policy，不计入配置指纹）。
  assert.match(code, /api\("\/v1\/admin\/network-policy"\);\$\("#inbound-cidrs"\)\.value=networkPolicy\.inbound_upload_cidrs\.join\("\\n"\);\$\("#outbound-cidrs"\)\.value=networkPolicy\.outbound_upload_cidrs\.join\("\\n"\)/);
  assert.match(code, /\$\("#network-policy-form"\)\?\.addEventListener\("submit",async event=>\{event\.preventDefault\(\);try\{await api\("\/v1\/admin\/network-policy",\{method:"PUT",json:\{inbound_upload_cidrs:cidrLines\("#inbound-cidrs"\),outbound_upload_cidrs:cidrLines\("#outbound-cidrs"\)\}\}\)/);
  assert.match(code, /function cidrLines\(selector\)\{return \$\(selector\)\.value\.split\(\/\[\\n,\]\/\)/);
  console.log('Upload source allowlist: form lives in 传输配置, loads from and saves to /v1/admin/network-policy OK');
})().catch(error => { console.error(error); process.exitCode = 1; });

// ---- 区域总览、通道策略、区域管理：所有显示内容都来自后端接口 ----
// 区域清单、健康状态、显示文字来自 /v1/me（zones、labels、portal_titles），通道来自 /v1/admin/effective-policy，
// 角色矩阵来自 /v1/admin/roles。前端不再自带区域清单、通道说明或任何显示文字：
// 这里既按行为断言渲染结果，也守住“脚本和页面里没有写死的数据”。
(async () => {
  const html = fs.readFileSync(`${__dirname}/../src/sfss/web/index.html`, 'utf8');
  const sectionOf = (name) => { const start = html.indexOf(`<section id="${name}"`); assert.ok(start > 0, name);
    return html.slice(start, html.indexOf('</section>', start)); };
  const zones = sectionOf('page-zones'), policyPage = sectionOf('page-policy-mgmt'), mgmt = sectionOf('page-zone-mgmt'), dash = sectionOf('page-dashboard');
  assert.match(zones, /<tbody id="zone-rows">/);
  assert.match(zones, /<div id="channel-list" class="channel-list">/);
  assert.doesNotMatch(zones, /<tr><td|接入网关证书身份|跨区通道矩阵/, 'no typed-in zone rows or static channel matrix in the page');
  for (const id of ['policy-rules-rows', 'policy-updated', 'outbound-policy-form', 'outbound-enabled', 'outbound-provider',
                    'outbound-approval-hours', 'outbound-download-hours', 'policy-registry', 'policy-mgmt-rows']) assert.ok(policyPage.includes(`id="${id}"`), id);
  assert.equal((policyPage.match(/class="outbound-class"/g) || []).length, 3);
  assert.match(policyPage, /<details[^>]*id="policy-registry"/, 'the registry that is not enforced is collapsed by default');
  assert.doesNotMatch(policyPage, /添加规则|未匹配默认拒绝|<th>操作<\/th>/);
  assert.match(mgmt, /<tbody id="role-matrix-rows">/);
  assert.match(mgmt, /<tbody id="effective-zone-rows">/);
  assert.doesNotMatch(mgmt, /<tr><td>(平台管理员|普通用户|服务身份)<\/td>/, 'the role matrix is rendered from role data');
  for (const id of ['dash-inbound-title', 'dashboard-outbound', 'metrics-time', 'dashboard-audit-more', 'admin-event-rows']) assert.ok(dash.includes(`id="${id}"`), id);
  assert.doesNotMatch(dash, /最近 100 条/, 'the dashboard no longer embeds the full audit log');

  // 脚本里不再有写死的区域清单、通道说明或显示文字
  for (const pattern of [/const zoneNames/, /defaultZoneCatalog/, /buildChannels/, /renderChannelMatrix/, /const statusNames/, /const actionNames/,
                         /"待扫描"|"已放行"|"心跳超时"|"绿区上传→红区下载"|"全功能开发模式"|"ClamAV 病毒扫描"/,
                         /title="SFSS 绿区文件门户"|"登录管理员后台"/]) assert.doesNotMatch(code, pattern, String(pattern));
  assert.match(code, /applyServerDirectory\(me\)/);
  assert.match(code, /api\("\/v1\/admin\/effective-policy"\)/);
  assert.match(code, /api\(`\/v1\/admin\/zones\/\$\{encodeURIComponent\(zone\.id\)\}`,\{method:"PUT",json:\{display_name:name\}\}\)/);

  // 行为：在假 DOM 里执行真实的渲染函数，数据全部来自模拟的接口返回
  const makeEl = () => ({hidden: false, value: '', textContent: '', className: '', children: [], title: '',
    replaceChildren() { this.children = []; }, append(...items) { this.children.push(...items); }, setAttribute() {}});
  const els = new Map(); const get = id => { if (!els.has(id)) els.set(id, makeEl()); return els.get(id); };
  const ctx = {$: get, state: {}, portal: 'admin', rolesCache: [], toast: () => {}, window: {prompt: () => null},
    emptyRow: (span, text) => ({span, text}), document: {createElement: () => makeEl(), createTextNode: text => Object.assign(makeEl(), {textContent: text})}};
  const line = marker => code.slice(code.indexOf(marker), code.indexOf('\n', code.indexOf(marker)));
  const part = (from, to) => code.slice(code.indexOf(from), code.indexOf(to));
  let i;
  vm.createContext(ctx);
  vm.runInContext(['function cell(', 'function zoneCell(', 'function actionButton(', 'function zoneName(', 'function approvalRuleText('].map(line).join('\n') + '\n' +
    part('/* ---- 区域目录与显示文字：全部来自后端接口 ----', 'function zoneName(') + '\n' +
    part('/* ---- 区域总览：区域清单与健康状态来自', '/* ---- 管理员数据加载') + '\n' +
    part('function renderPolicyRules(', '/* ---- 访问来源（只读）') + '\n' +
    code.slice(i = code.indexOf('function applyPortalLayout(){'), code.indexOf('\n}\n', i) + 3), ctx);
  const me = {zones: [
      {id: 'green', kind: 'data', display_name: '研发办公区', renamed: true, capabilities: ['inbound_upload', 'outbound_download'],
       effective_capabilities: ['inbound_upload'], source: 'deployment', health: {status: 'healthy', interval_seconds: 30, last_seen_seconds_ago: 4}},
      {id: 'red', kind: 'data', display_name: '红区', capabilities: ['inbound_download', 'outbound_upload'],
       effective_capabilities: ['inbound_download'], source: 'database', health: {status: 'stale', last_seen_seconds_ago: 140}},
      {id: 'admin', kind: 'management', display_name: '管理区', capabilities: [], effective_capabilities: [], source: 'deployment',
       health: {status: 'unknown', last_seen_seconds_ago: null}}],
    labels: {zones: {green: '绿区', red: '红区', admin: '管理区'}, capabilities: {inbound_upload: '文件传入上传', inbound_download: '传入文件下载'},
      kinds: {data: '数据区', management: '管理区'}, zone_sources: {deployment: '部署清单', database: '数据库托管'},
      zone_health: {healthy: '在线', stale: '心跳超时', unknown: '未检测'}, object_states: {released: '已放行'}, outbound_states: {},
      audit_actions: {}, deployment_modes: {inbound: '绿区上传→红区下载'}, directions: {inbound: '传入'}, scanners: {mock: 'Mock'},
      scanner_details: {mock: '开发模拟扫描器'}, pages: {'user-mgmt': '用户管理'}},
    portal_titles: {admin: {brand: 'SFSS 管理员后台', login: '登录管理员后台'}}};
  ctx.applyServerDirectory(me);
  assert.equal(ctx.zoneName('green'), '研发办公区');                          // 接口下发的显示名优先于默认词汇
  assert.equal(ctx.modeNames.inbound, '绿区上传→红区下载');
  assert.equal(ctx.document.title, 'SFSS 管理员后台');                        // 门户标题来自接口
  const textOf = el => el.children.length ? el.children.map(textOf).join('') : (el.textContent || '');   // 浏览器里 textContent 是子节点文字的拼接
  const texts = el => el.children.map(textOf);
  const rowTexts = (selector, row = 0) => get(selector).children[row].children.map(textOf);
  ctx.renderZonesTable();
  assert.equal(get('#zone-rows').children.length, 3);
  assert.deepEqual(rowTexts('#zone-rows', 0), ['研发办公区已改名', '数据区', '文件传入上传', '部署清单', '在线4 秒前收到心跳']);
  assert.deepEqual(rowTexts('#zone-rows', 1), ['红区', '数据区', '传入文件下载', '数据库托管', '心跳超时140 秒前收到心跳']);
  assert.deepEqual(rowTexts('#zone-rows', 2), ['管理区', '管理区', '管理与审批，不参与文件传输', '部署清单', '管理入口']);
  ctx.renderZoneOverview('#dashboard-zone-rows');
  assert.deepEqual(texts(get('#dashboard-zone-rows').children[1]), ['红区', '传入文件下载', '心跳超时']);
  assert.equal(get('#dashboard-zone-rows').children[1].children[2].className, 'status-disabled');
  const policy = {generated_at: 1796100000, steps: {type_detection: '内容类型识别', release: '放行 / 隔离'}, scanner_names: {mock: 'Mock'},
    directions: {inbound: {deployed: true, enabled: true, source_zone: 'green', destination_zone: 'red',
        steps: ['type_detection', 'mock', 'release'], classification: 'recognized_types_only', approval: null, retention_label: '上传后 7 天',
        upload_source_cidrs: ['10.11.14.0/24', '10.13.14.0/24']},
      outbound: {deployed: false}},
    classifications: {recognized_types_only: '全部（内容类型必须可识别）'}, approval_providers: {}};
  ctx.renderChannels(policy);
  const cards = get('#channel-list').children;
  assert.equal(cards.length, 2);
  assert.deepEqual(texts(cards[0].children[1]), ['研发办公区', '→', '内容类型识别', '→', 'Mock', '→', '放行 / 隔离', '→', '红区']);
  assert.deepEqual(texts(cards[0].children[2]), ['来源网段', '10.11.14.0/24, 10.13.14.0/24', '文件有效期', '上传后 7 天', '审批', '不需要审批',
                                                 '允许的分类', '全部（内容类型必须可识别）']);
  assert.equal(cards[0].children[2].children[1].className, 'cidr-list');     // 过长的网段列表换行显示，不截断
  assert.deepEqual(texts(cards[1].children[1]), ['本部署未启用这个方向']);
  assert.equal(cards[1].children[0].children[1].textContent, '未部署');
  assert.match(get('#channels-note').textContent, /按实际配置生成于 /);
  ctx.renderChannels(undefined);
  assert.match(get('#channel-list').children[0].textContent, /仅平台管理员/);
  ctx.renderPolicyRules(policy);
  assert.deepEqual(rowTexts('#policy-rules-rows'), ['1', '研发办公区', '红区', '全部（内容类型必须可识别）', '内容类型识别 → Mock → 放行 / 隔离',
    '不需要审批', '上传后 7 天', '10.11.14.0/24, 10.13.14.0/24', '启用']);
  // 审批一列：审批方式的名称、流程名、级别数和“流程没配好”的提示全部来自接口，前端不自己拼词
  const workflowPolicy = {...policy, approval_providers: {local: '本地审批', workflow: '审批流程（平台内逐级审批）'},
    directions: {...policy.directions, outbound: {deployed: true, enabled: true, source_zone: 'red', destination_zone: 'green',
      steps: ['type_detection', 'release'], allowed_classifications: ['GENERAL'], upload_source_cidrs: [],
      approval: {provider: 'workflow', provider_label: '审批流程（平台内逐级审批）', timeout_label: '24 小时',
                 workflow: {name: '外发审批', level_count: 2, ready: true}}}}};
  ctx.renderPolicyRules(workflowPolicy);
  assert.equal(rowTexts('#policy-rules-rows', 1)[5], '审批流程（平台内逐级审批）（24 小时内处理） · 外发审批 · 2 级');
  workflowPolicy.directions.outbound.approval.workflow.ready = false;          // 审批方式指向一个没启用的流程：如实提示申请会被隔离
  ctx.renderPolicyRules(workflowPolicy);
  assert.match(rowTexts('#policy-rules-rows', 1)[5], / · 流程未启用或没有级别，外发申请会被隔离$/);
  workflowPolicy.directions.outbound.approval = {provider: 'wecom', timeout_label: '8 小时'};   // 旧方式只给名称和时限
  workflowPolicy.approval_providers.wecom = '企业微信';
  ctx.renderPolicyRules(workflowPolicy);
  assert.equal(rowTexts('#policy-rules-rows', 1)[5], '企业微信（8 小时内处理）');
  ctx.renderPolicyRules(null);
  assert.equal(get('#policy-rules-rows').children[0].span, 9);
  assert.equal(cards[1].children.length, 2, 'an undeployed direction shows no empty settings');
  ctx.renderEffectiveZones();
  assert.equal(rowTexts('#effective-zone-rows', 0).length, 5);
  assert.equal(get('#effective-zone-rows').children[0].children[4].children[0].textContent, '重命名');
  ctx.rolesCache = [{label: '平台管理员', capabilities: [], admin_pages: ['*'], can_approve: 1, can_transfer: 0, description: '全部管理权限'},
                    {label: '绿区用户', capabilities: ['inbound_upload'], admin_pages: [], can_approve: 0, can_transfer: 1, description: '仅绿区操作'}];
  ctx.renderRoleMatrix();
  assert.deepEqual(rowTexts('#role-matrix-rows', 0), ['平台管理员', '—', '可审批', '全部', '全部管理权限']);
  assert.deepEqual(rowTexts('#role-matrix-rows', 1), ['绿区用户', '文件传入上传', '—', '—', '仅绿区操作']);
  console.log('Zone overview, channel policy and zone management: every displayed value comes from backend APIs OK');
})().catch(error => { console.error(error); process.exitCode = 1; });

// ---- 审批：待我审批、审批决定对话框、审批记录、驳回后重新提交、审批流程配置 ----
// 在假 DOM 里执行 app.js 末尾“审批”一节、外发列表的行渲染和上传表单的提交处理器：显示文字来自 labels，
// 数据来自接口。审批人是域用户、在区域门户处理待办，这条路在开发控制台的页面上走不到，只能靠行为断言。
(async () => {
  const pages = fs.readFileSync(`${__dirname}/../src/sfss/web/index.html`, 'utf8');
  const section = id => pages.slice(pages.indexOf(`<section id="${id}"`), pages.indexOf('</section>', pages.indexOf(`<section id="${id}"`)));
  const todoPage = section('page-approvals');
  const flowSection = section('page-approval-flow');
  assert.match(todoPage, /<tbody id="approval-todo-rows"><\/tbody>/);
  assert.doesNotMatch(todoPage, /admin-page/, 'the to-do page belongs to the zone portals, not to the admin console');
  assert.match(flowSection, /class="page admin-page"/, 'the workflow definition is an admin-console page');
  assert.match(pages, /data-page="approvals"[^>]*id="nav-approvals"><span class="nav-ico">✓<\/span><span class="nav-label">待我审批<\/span><span id="approvals-badge" class="count-badge" hidden>/);
  for (const id of ['approval-flow-form', 'approval-flow-enabled', 'approval-flow-name', 'approval-remind-after', 'approval-remind-repeat',
                    'approval-level-add', 'approval-level-name-list', 'approval-level-name-new', 'approval-level-name-add', 'approval-levels',
                    'approval-email-notify', 'approval-smtp-host', 'approval-smtp-port',
                    'approval-smtp-security', 'approval-smtp-username', 'approval-smtp-sender', 'approval-portal-url', 'approval-password-status',
                    'approval-wecom-notify', 'approval-feishu-notify', 'approval-decision-url', 'approval-connector-status',
                    'approval-flow-status', 'approval-delivery-rows', 'approval-request-rows', 'approval-portals', 'approval-smtp-fields'])
    assert.ok(flowSection.includes(`id="${id}"`), id);
  for (const id of ['outbound-supersedes', 'outbound-resubmit-note', 'outbound-resubmit-cancel'])
    assert.ok(section('page-transfer-submit').includes(`id="${id}"`), `${id} lives in 提交外发, where a rejected request is resubmitted`);
  assert.ok(section('page-policy-mgmt').includes('id="outbound-provider-note"'), 'the approval provider is chosen in 通道策略');
  // 页面里不再写死审批方式、加密方式和审批人：两个下拉框是空的，选项全部由接口下发
  assert.match(flowSection, /<select id="approval-smtp-security"><\/select>/);
  // 布局（2026-12-17）：一张表单分两张卡片，卡片里按组分区（标题 h4，带 role=group 与 aria-labelledby）；“保存流程”只在
  // 随页面滚动的操作条里，保存结果也在那里——此前它只在卡片最上面，改到下面要滚回去找；四段内容用的是与卡片标题同样大的 h3。
  const flowMarkup = pages.slice(pages.indexOf('<form id="approval-flow-form"'), pages.indexOf('</form>', pages.indexOf('<form id="approval-flow-form"')));
  assert.deepEqual([...flowMarkup.matchAll(/<h3>([^<]+)<\/h3>/g)].map(match => match[1]), ['外发审批流程', '审批入口与通知渠道']);
  assert.deepEqual([...flowMarkup.matchAll(/<h4 id="([^"]+)">([^<]+)<\/h4>/g)].map(match => [match[1], match[2]]),
                   [['approval-levels-heading', '审批级别'], ['approval-portals-heading', '区域门户'],
                    ['approval-im-heading', '企业微信 / 飞书'], ['approval-email-heading', '邮件通知']]);
  for (const match of flowMarkup.matchAll(/<div class="config-group" role="group" aria-labelledby="([^"]+)">/g))
    assert.ok(flowMarkup.includes(`<h4 id="${match[1]}">`), `${match[1]} names its group`);
  assert.equal((flowMarkup.match(/class="card config-form"/g) || []).length, 2, 'the form holds two cards');
  assert.equal((flowSection.match(/>保存流程<\/button>/g) || []).length, 1, 'exactly one button saves the workflow');
  assert.match(flowSection, /<div class="config-actions">\s*<p id="approval-flow-status" class="is-hint" role="status" aria-live="polite">[^<]*<\/p>\s*<button class="primary" type="submit">保存流程<\/button>\s*<\/div>/,
               'the save button and its result share the action bar; the initial sentence carries is-hint, hidden on phones');
  assert.doesNotMatch(flowSection, /table-heading"><h3>(审批入口|审批级别|通知渠道|邮件通知)/, 'sections inside the form are groups, not table headings');
  assert.match(flowSection, /<label class="check-label config-switch"><input id="approval-flow-enabled" type="checkbox"> 启用审批流程<\/label>/,
               'the enable switch sits in the title row of the workflow card');
  assert.match(pages, /<select id="outbound-provider"><\/select>/);
  // 页面顶部不显示“病毒扫描已关闭”的提示（2026-12-10 明确决定去掉，不要加回）；“扫描器组合”下面由接口文字填充说明
  assert.doesNotMatch(pages, /virus-scan-banner/);
  assert.doesNotMatch(code, /virus-scan-banner/);
  assert.match(pages, /<small id="config-scanners-note" class="provider-note"><\/small>/);
  assert.doesNotMatch(code, /decideOutboundTransfer|admin-approval-rows|Local 本地审批|WeCom 企业微信/);
  assert.match(code, /state\.approvalApprover=Boolean\(me\.approval_approver\)/);
  assert.match(code, /approval_states:approvalStates, approval_decisions:approvalDecisions,\s*approval_notices:approvalNotices, approval_delivery:approvalDelivery, smtp_security:smtpSecurity/);
  assert.match(code, /api\("\/v1\/admin\/approval-workflow",\s*\{method:"PUT",\s*json:payload\}\)/);
  assert.match(code, /api\(`\/v1\/outbound\/\$\{transfer\.id\}\/decision`,\s*\{method:"POST",\s*json:\{approved,\s*comment\}\}\)/);

  // 可见性：待我审批只给指定审批人（且外发已部署）；审批流程页只给平台管理员
  {
    const nav = {state: {rolePermissions: {admin_pages: []}, approvalApprover: false}, currentZone: 'red', zoneCatalog: [],
                 ADMIN_PAGES: new Set(), inboundAvailable: () => true, outboundAvailable: () => true};
    vm.runInNewContext(code.slice(code.indexOf('function transferAllowed('), code.indexOf('function refreshNav(')), nav);
    assert.equal(nav.pageVisible('approvals'), false);
    nav.state.approvalApprover = true;
    assert.equal(nav.pageVisible('approvals'), true);
    nav.outboundAvailable = () => false;
    assert.equal(nav.pageVisible('approvals'), false, 'no to-do page while outbound is not deployed');
    nav.outboundAvailable = () => true;
    assert.equal(nav.pageVisible('approval-flow'), false);
    nav.state.rolePermissions.admin_pages = ['approval-flow'];
    assert.equal(nav.pageVisible('approval-flow'), false, 'a page grant on a role is not enough: the API accepts platform administrators only');
    nav.state.rolePermissions.admin_pages = ['*'];
    assert.equal(nav.pageVisible('approval-flow'), true);
    assert.equal(nav.pageVisible('approvals'), true, 'an administrator who is also a designated approver keeps the to-do page');
    nav.state.approvalApprover = false;
    assert.equal(nav.pageVisible('approvals'), false, 'being an administrator does not make an account an approver');
  }

  // ---- 假 DOM：够用的元素模型（append / remove / querySelector / select 的已选项 / 事件监听） ----
  const makeNode = (tag = 'div') => {
    const el = {tagName: tag.toUpperCase(), children: [], parent: null, hidden: false, value: '', textContent: '', className: '', disabled: false,
                checked: false, selected: false, open: false, multiple: false, id: '', files: [], listeners: {},
      append(...items) { for (const item of items) { if (item && typeof item === 'object') item.parent = el; el.children.push(item); } },
      replaceChildren(...items) { el.children = []; el.append(...items); },
      remove() { if (el.parent) el.parent.children = el.parent.children.filter(child => child !== el); el.parent = null; },
      addEventListener(type, handler) { el.listeners[type] = handler; },
      querySelector(selector) { return findAll(el, selector)[0] || null; },
      querySelectorAll(selector) { return findAll(el, selector); },
      focus() {}, showModal() { el.open = true; }, close() { el.open = false; if (el.listeners.close) el.listeners.close({}); }};
    if (tag === 'select') Object.defineProperty(el, 'selectedOptions', {get: () => el.children.filter(option => option.selected)});
    Object.defineProperty(el, 'childNodes', {get: () => el.children});
    return el;
  };
  const matches = (el, simple) => {
    const tag = /^[a-z]+/.exec(simple), id = /#([\w-]+)/.exec(simple), classes = [...simple.matchAll(/\.([\w-]+)/g)].map(m => m[1]),
          attrs = [...simple.matchAll(/\[([\w-]+)="([^"]*)"\]/g)];
    return (!tag || el.tagName === tag[0].toUpperCase()) && (!id || el.id === id[1])
      && classes.every(name => String(el.className).split(/\s+/).includes(name)) && attrs.every(([, name, value]) => el[name] === value);
  };
  const findAll = (node, selector) => selector.split(',').flatMap(part => {
    const chain = part.trim().split(/\s+/), found = [];
    const walk = (el, depth) => { for (const child of el.children) {
      if (matches(child, chain[depth])) { if (depth === chain.length - 1) found.push(child); else walk(child, depth + 1); }
      walk(child, depth); } };
    walk(node, 0);
    return found;
  });
  const body = makeNode('body');
  const els = new Map();
  const get = id => { if (!els.has(id)) { const node = makeNode(['#outbound-provider', '#approval-smtp-security'].includes(id) ? 'select' : 'div');
                             node.id = id.slice(1); els.set(id, node); body.append(node); } return els.get(id); };
  const textOf = el => el.children.length ? el.children.map(textOf).join('') : (el.textContent || '');
  const texts = el => el.children.map(textOf);
  const calls = [], toasts = [], evidence = [], replies = {};
  let outbound = {transfers: []};
  replies['/v1/outbound'] = () => outbound;                                           // 外发列表（审批后也刷新）
  const ctx = {$: get, document: {createElement: tag => makeNode(tag), body, querySelectorAll: selector => findAll(body, selector)},
    state: {user: 'approver1', approvalApprover: true, approver: false, globalAdmin: 0, effectivePolicy: null}, portal: 'red',
    // 区域目录（/v1/me 的 zones）：审批入口的开关按其中的数据区生成，名称取区域当前的显示名；管理面不是门户
    zoneCatalog: [{id: 'green', kind: 'data', displayName: '办公网'}, {id: 'red', kind: 'data', displayName: '内网'},
                  {id: 'admin', kind: 'management', displayName: '管理台'}],
    outboundAvailable: () => true, URLSearchParams, window: {prompt: () => null}, scannerDetailNames: {}, approvalUsersCache: [],
    outboundStatusNames: {pending_approval: '待审批', approval_rejected: '审批拒绝'},
    approvalStates: {pending: '审批中', approved: '已通过', rejected: '已驳回', expired: '已过期'},
    approvalDecisions: {approved: '批准', rejected: '拒绝'}, approvalNotices: {pending: '待审批通知', reminder: '超时提醒'},
    approvalDelivery: {retrying: '等待重试', stopped: '已停止重试'},
    smtpSecurity: {starttls: 'STARTTLS（587 等端口）', ssl: 'SSL/TLS（465 等端口）'},
    notifyChannels: {'': '自动（优先企业微信 → 飞书 → 邮件）', wecom: '企业微信', feishu: '飞书', email: '邮件'},
    scanDetailsCell: () => ctx.cell('扫描'), multipartUpload: async (...args) => { calls.push({multipart: args}); },
    uploadProgress: () => () => {}, loadAdmin: async () => { calls.push({refreshed: 'admin'}); },
    showApprovalEvidence: transfer => evidence.push(['evidence', transfer.id]),
    openEvidenceDialog: (title, lines) => evidence.push([title, lines]),
    api: async (path, options = {}) => {
      calls.push({path, method: options.method || 'GET', json: options.json ? JSON.parse(JSON.stringify(options.json)) : undefined});
      const key = Object.keys(replies).sort((a, b) => b.length - a.length).find(k => path === k || path.startsWith(`${k}?`) || path.startsWith(`${k}/`));
      if (key && replies[key] instanceof Error) throw replies[key];
      return key && typeof replies[key] === 'function' ? replies[key](options) : key ? replies[key] : undefined; },
    toast: message => toasts.push(message)};
  const plain = value => JSON.parse(JSON.stringify(value));                     // vm 是另一个 realm：先归一化再比较
  const line = marker => code.slice(code.indexOf(marker), code.indexOf('\n', code.indexOf(marker)));
  const fn = marker => { const i = code.indexOf(marker), open = code.indexOf('{', i); let depth = 0, j = open;   // 按花括号配对截出一个函数
    for (; j < code.length; j++) { if (code[j] === '{') depth++; else if (code[j] === '}' && --depth === 0) break; }
    return code.slice(i, j + 1); };
  vm.createContext(ctx);
  vm.runInContext(['function cell(', 'function actionButton(', 'function formatSize('].map(line).join('\n') + '\n' +
    fn('function emptyRow(') + fn('function formatScanDetail(') + fn('async function loadOutbound(append=false){') + '\n' +
    code.slice(code.indexOf('/* ---- 审批：待我审批（区域门户）')), ctx);
  assert.match(fn('async function multipartUpload('), /if\(direction==="outbound"&&supersedes\)payload\.supersedes=supersedes;/,
    'a resubmission reaches POST /v1/uploads as supersedes');

  // ---- 外发列表：进度、谁能处理、审批记录、修改后重新提交 ----
  const history = [{level_order: 1, username: 'approver2', decision: 'approved', comment: '同意，注意脱敏', created_at: 1700000000}];
  outbound = {transfers: [
    {id: 'w-1', filename: 'a.txt', sha256: 'aaaaaaaaaaaaaaaaaaa', uploader: 'alice', state: 'pending_approval', classification: 'GENERAL',
     approval: {state: 'pending', current_level: 1, level_count: 2, level_name: '部门主管', approvers: ['approver1', 'approver2'], history: [], workflow_name: '外发审批'},
     links: {supersedes: 'w-0', superseded_by: null}},
    {id: 'w-2', filename: 'b.txt', sha256: 'bbbbbbbbbbbbbbbbbbb', uploader: 'bob', state: 'pending_approval',
     approval: {state: 'pending', current_level: 2, level_count: 2, level_name: '安全负责人', approvers: ['approver3'], history, workflow_name: '外发审批'}, links: {}},
    {id: 'w-3', filename: 'c.txt', sha256: 'ccccccccccccccccccc', uploader: 'approver1', state: 'approval_rejected', resubmittable: true,
     approval: {state: 'rejected', history: [{level_order: 1, username: 'approver2', decision: 'rejected', comment: '含内部项目代号', created_at: 2}]}, links: {}},
    {id: 'w-4', filename: 'd.txt', sha256: 'ddddddddddddddddddd', uploader: 'alice', state: 'approval_rejected', resubmittable: true, links: {}},
    {id: 'l-1', filename: 'legacy.txt', sha256: 'eeeeeeeeeeeeeeeeeee', uploader: 'alice', state: 'pending_approval'}]};
  await ctx.loadOutbound();
  const rows = () => get('#outbound-rows').children, rowLabels = tr => [...tr.children[6].children].map(button => button.textContent);
  assert.equal(rows().length, 5);
  assert.equal(textOf(rows()[0].children[0].children[1]), 'aaaaaaaaaaaa… · 修改后重新提交的申请');
  assert.equal(textOf(rows()[0].children[2].children[1]), '审批中 · 第 1/2 级（部门主管） · 待 approver1、approver2 处理');
  assert.deepEqual(rowLabels(rows()[0]), ['批准', '拒绝', '审批记录']);               // 我是当前级别的指定审批人
  assert.equal(textOf(rows()[1].children[2].children[1]), '审批中 · 第 2/2 级（安全负责人） · 待 approver3 处理');
  assert.deepEqual(rowLabels(rows()[1]), ['审批记录']);                              // 不在我这一级：只看记录
  assert.deepEqual(rowLabels(rows()[2]), ['审批记录', '修改后重新提交']);              // 本人被驳回的申请
  assert.deepEqual(rowLabels(rows()[3]), []);                                        // 别人的申请不能替他重新提交
  assert.deepEqual(rowLabels(rows()[4]), []);                                        // 旧的本地审批在区域门户不能处理（与后端的 403 一致）
  [...rows()[1].children[6].children][0].onclick();
  assert.deepEqual(plain(evidence.pop()), ['审批记录 · b.txt', ['流程：外发审批 · 状态：审批中', '当前：第 2/2 级（安全负责人） · 待 approver3 处理',
    '第 1 级 · approver2 · 批准：同意，注意脱敏 · ' + new Date(1700000000 * 1000).toLocaleString()]]);
  ctx.portal = 'combined'; ctx.state.approver = true; ctx.state.user = 'alice';       // 开发控制台里的角色审批员
  await ctx.loadOutbound();
  assert.deepEqual(rowLabels(rows()[4]), ['批准', '拒绝']);
  assert.deepEqual(rowLabels(rows()[0]), ['审批记录']);                              // 平台内审批仍只认指定审批人，角色审批员身份不叠加
  ctx.state.approver = false;

  // ---- 驳回后修改重提：沿用上传表单，把被驳回的那次申请带进分片上传，提交后清掉关联 ----
  const uploadStart = code.indexOf('$("#outbound-upload-form")?.addEventListener');
  vm.runInContext(code.slice(uploadStart, code.indexOf('}});', uploadStart) + 4), ctx);
  const form = get('#outbound-upload-form'); form.reset = () => {};
  ctx.startResubmit({id: 'w-2', filename: 'b.txt'});
  assert.equal(get('#outbound-supersedes').value, 'w-2');
  assert.equal(get('#outbound-resubmit-note').hidden, false);
  assert.match(get('#outbound-resubmit-text').textContent, /^正在重新提交“b\.txt”的修改版/);
  // 表单自己说明它处在“重新提交”状态：标题、说明、按钮和驳回原因都在表单里，上次填的用途也带进来。
  // 此前只在表单下方留一行提示，表单和新建申请时一模一样，看不出该在哪里操作（2026-12 在浏览器里实测确认）。
  assert.deepEqual([get('#outbound-form-title').textContent, get('#outbound-form-lead').textContent, get('#outbound-submit').textContent,
                    get('#outbound-resubmit-reason').textContent, get('#outbound-upload-form').className],
                   ['重新提交：b.txt', '上传修改后的文件并填写外发用途。新的申请会取代被驳回的那次，重新走审批流程。', '提交修改版',
                    '上次拒绝：（未填写原因）', 'resubmitting']);
  ctx.startResubmit({id: 'w-5', filename: 'e.txt', purpose: '交付客户评审',
                     approval: {history: [{username: 'approver2', decision: 'approved', comment: '同意'}, {username: 'approver3', decision: 'rejected', comment: '含内部项目代号'}]}});
  assert.deepEqual([get('#outbound-resubmit-reason').textContent, get('#outbound-purpose').value],
                   ['上次由 approver3 拒绝：含内部项目代号', '交付客户评审']);          // 取审批记录的最后一步；决定用接口下发的名称
  ctx.cancelResubmit();
  assert.deepEqual([get('#outbound-form-title').textContent, get('#outbound-submit').textContent, get('#outbound-resubmit-note').hidden,
                    get('#outbound-resubmit-reason').textContent, get('#outbound-upload-form').className],
                   ['提交外发', '提交外发审批', true, '', '']);                        // 取消后表单恢复成新建申请的样子
  ctx.startResubmit({id: 'w-2', filename: 'b.txt'});                                 // 回到下面提交测试要用的状态
  get('#outbound-file').files = [{name: 'b-fixed.txt', size: 5}]; get('#outbound-purpose').value = '已脱敏，重新提交';
  await form.listeners.submit({preventDefault() {}, target: form, submitter: makeNode('button')});
  const upload = calls.filter(call => call.multipart).pop();
  assert.deepEqual([upload.multipart[1], upload.multipart[3], upload.multipart[4]], ['outbound', '已脱敏，重新提交', 'w-2']);
  assert.deepEqual([get('#outbound-supersedes').value, get('#outbound-resubmit-note').hidden, get('#outbound-resubmit-text').textContent], ['', true, '']);
  ctx.startResubmit({id: 'w-3', filename: 'c.txt'});
  get('#outbound-resubmit-cancel').listeners.click();
  assert.deepEqual([get('#outbound-supersedes').value, get('#outbound-resubmit-note').hidden], ['', true]);

  // ---- 待我审批：列表、徽标、决定对话框 ----
  const pending = [
    {id: 'w-1', filename: 'a.txt', uploader: 'alice', size: 23, classification: 'GENERAL', purpose: '交付客户 X 的 GDS 出片', created_at: 1700000000,
     current_level: 1, level_count: 2, level_name: '部门主管', level_entered_at: 1700000100, approval_expires_at: 1700864000},
    {id: 'w-9', filename: 'd.txt', uploader: 'dan', size: 2300, classification: null, purpose: '', created_at: 1700000000,
     current_level: 2, level_count: 3, level_name: '', level_entered_at: 0, approval_expires_at: null}];
  replies['/v1/approvals/pending'] = {requests: pending};
  await ctx.loadApprovals();
  const todo = () => get('#approval-todo-rows').children, todoActions = tr => [...tr.children[6].children];
  assert.equal(todo().length, 2);
  assert.match(textOf(todo()[0].children[0]), /^a\.txt23 B · .+ 提交$/);
  assert.deepEqual([textOf(todo()[0].children[1]), textOf(todo()[0].children[2]), textOf(todo()[0].children[3])], ['alice', 'GENERAL', '第 1/2 级（部门主管）']);
  assert.deepEqual(texts(todo()[1]).slice(1, 6), ['dan', '—', '第 2/3 级', '—', '—']);
  assert.deepEqual(todoActions(todo()[0]).map(button => button.textContent), ['证据', '批准', '拒绝']);
  assert.deepEqual([get('#approvals-badge').textContent, get('#approvals-badge').hidden], ['2', false]);
  assert.match(get('#approvals-status').textContent, /^共 2 份等你处理/);
  todoActions(todo()[0])[0].onclick();
  assert.deepEqual(plain(evidence.pop()), ['evidence', 'w-1']);                      // 审批前可以看证据（类型、哈希、扫描结论、用途）
  const dialog = () => body.children.find(child => child.tagName === 'DIALOG');
  const confirmOf = current => current.children[3].children[1], commentOf = current => current.children[2].children[0];
  const decisions = () => calls.filter(call => call.path && call.path.endsWith('/decision'));
  todoActions(todo()[1]).find(button => button.textContent === '拒绝').onclick();
  let current = dialog();
  assert.equal(current.open, true);
  assert.equal(textOf(current.children[0]), '拒绝：d.txt');
  assert.match(textOf(current.children[1]), /申请人：dan\n[\s\S]*外发用途：（未填写）\n\n扫描结论：\n暂无扫描记录\n\n驳回后申请人可以修改文件重新提交/);
  await confirmOf(current).onclick();
  assert.deepEqual([decisions().length, toasts.pop()], [0, '请填写驳回原因']);              // 驳回必须写原因
  commentOf(current).value = '  含内部项目代号，请脱敏后重提  ';
  await confirmOf(current).onclick();
  assert.deepEqual(decisions().pop(), {path: '/v1/outbound/w-9/decision', method: 'POST', json: {approved: false, comment: '含内部项目代号，请脱敏后重提'}});
  assert.equal(current.parent, null);                                                    // 对话框关闭后移除
  assert.equal(dialog(), undefined);
  todoActions(todo()[0]).find(button => button.textContent === '批准').onclick();
  current = dialog();
  assert.match(textOf(current.children[1]), /外发用途：交付客户 X 的 GDS 出片[\s\S]*批准后进入下一级；最后一级批准后文件放行到绿区。$/);
  replies['/v1/outbound/w-1/decision'] = new Error('只有当前级别的审批人可以处理');
  calls.length = 0;
  await confirmOf(current).onclick();
  assert.deepEqual([toasts.pop(), confirmOf(current).disabled, current.open], ['只有当前级别的审批人可以处理', false, true]);   // 失败：留在对话框里，可以重试
  assert.equal(calls.some(call => call.refreshed === 'admin'), false, 'a zone user has nothing to refresh in the admin console');
  delete replies['/v1/outbound/w-1/decision'];
  ctx.state.globalAdmin = 1;                                                            // 审批后外发列表与管理台总览一起刷新
  await confirmOf(current).onclick();
  assert.deepEqual(decisions().pop(), {path: '/v1/outbound/w-1/decision', method: 'POST', json: {approved: true, comment: ''}});
  assert.equal(current.parent, null);
  assert.equal(calls.some(call => call.refreshed === 'admin'), true);
  ctx.state.globalAdmin = 0;
  replies['/v1/approvals/pending'] = {requests: []};
  await ctx.loadApprovals();
  assert.match(textOf(todo()[0]), /当前没有等你处理的申请/);
  assert.deepEqual([get('#approvals-badge').hidden, get('#approvals-badge').textContent], [true, '0']);
  replies['/v1/approvals/pending'] = {requests: pending};
  await ctx.refreshApprovalBadge();
  assert.equal(get('#approvals-badge').hidden, false);
  ctx.state.approvalApprover = false;                                                     // 不是审批人：不请求待办，徽标不显示
  calls.length = 0;
  await ctx.refreshApprovalBadge();
  assert.deepEqual([calls.length, get('#approvals-badge').hidden], [0, true]);

  // ---- 审批流程配置（管理台）：读取、编辑、保存、失败原因 ----
  ctx.portal = 'admin';
  ctx.approvalUsersCache = [{username: 'alice', email: 'alice@example.internal', enabled: 1}, {username: 'bob', enabled: 1},
                            {username: 'carol', enabled: 0, email: ''}];
  const definition = {enabled: true, name: '外发审批', remind_after_minutes: 60, remind_repeat_minutes: 0,
    levels: [{order: 1, name: '部门主管', approvers: ['alice', 'bob']}, {order: 2, name: '安全负责人', approvers: ['sso-first-login']}],
    email: {notify: true, host: 'smtp.example.internal', port: 465, security: 'ssl', username: 'sfss', sender: 'sfss@example.internal',
            portal_url: 'https://red.example.internal'},
    channels: {wecom: true, feishu: false, decision_url: 'https://approve.example.com'},
    portals: {green: true}, portals_closed: ['red']};
  const connector = {configured: false, errors: ['approval relay URL must be HTTPS', 'approval relay CA file is unavailable']};
  const problems = [{request_id: 'w-1', filename: 'a.txt', kind: 'reminder', recipient: 'bob', channel: 'email', attempts: 3, error: '该账号没有邮箱地址', delivery_state: 'stopped'},
                    {request_id: 'w-2', filename: 'b.txt', kind: 'pending', recipient: 'zs', channel: 'wecom', attempts: 1, error: 'ConnectionRefusedError', delivery_state: 'retrying'}];
  const requests = [
    {id: 'w-1', filename: 'a.txt', uploader: 'alice', created_at: 1700000000, approval_expires_at: 1700864000, request_state: 'pending', current_level: 1,
     approval: {state: 'pending', current_level: 1, level_count: 2, level_name: '部门主管', approvers: ['alice', 'bob'], history: []}},
    {id: 'w-3', filename: 'c.txt', uploader: 'carol', created_at: 1700000000, approval_expires_at: null, request_state: 'rejected',
     approval: {state: 'rejected', level_count: 2, history: [{level_order: 1, username: 'bob', decision: 'rejected', comment: '缺少审批单号', created_at: 5}]}},
    {id: 'w-4', filename: 'd.txt', uploader: 'dan', created_at: 1700000000, approval_expires_at: 1700864000, request_state: 'expired', approval: {state: 'expired', history: []}}];
  const flow = present => ({workflow: JSON.parse(JSON.stringify(definition)), delivery_problems: present ? [] : problems, password_file_present: present,
                            connector: present ? {configured: true, errors: []} : connector});
  replies['/v1/admin/approval-workflow'] = {workflow: definition, delivery_problems: problems, password_file_present: false, connector};
  replies['/v1/admin/approval-requests'] = {requests};
  await ctx.loadApprovalFlow();
  // 审批入口：可以处理审批的门户（接口的 portals）各有开关；提交外发的一侧（接口的 portals_closed）置灰写着“不允许”，没有开关。
  // 文字用区域目录里的显示名（管理面不在其中），勾选状态来自接口
  const portals = () => get('#approval-portals').children;
  assert.deepEqual(portals().map(label => [label.textContent, label.children[0].checked, label.children[0].disabled, label.className]),
                   [['办公网门户可以处理审批', true, false, 'check-label'], ['内网门户不允许处理审批', false, true, 'check-label config-closed']]);
  assert.deepEqual(['#approval-flow-enabled', '#approval-email-notify', '#approval-wecom-notify', '#approval-feishu-notify'].map(id => get(id).checked), [true, true, true, false]);
  // 邮件服务器的各项只在勾选“发送邮件”时显示：取消勾选就收起，填过的值留着；重新勾选再显示
  assert.deepEqual([get('#approval-smtp-fields').hidden, get('#approval-password-status').hidden], [false, false]);
  get('#approval-email-notify').checked = false; get('#approval-email-notify').listeners.change();
  assert.deepEqual([get('#approval-smtp-fields').hidden, get('#approval-password-status').hidden], [true, true], 'unchecking email collapses its fields');
  assert.equal(get('#approval-smtp-host').value, 'smtp.example.internal');
  get('#approval-email-notify').checked = true; get('#approval-email-notify').listeners.change();
  assert.deepEqual([get('#approval-smtp-fields').hidden, get('#approval-password-status').hidden], [false, false]);
  assert.equal(get('#approval-decision-url').value, 'https://approve.example.com');
  assert.match(get('#approval-connector-status').textContent, /尚未配置[\s\S]*approval relay URL must be HTTPS；approval relay CA file is unavailable/);   // 缺什么如实列出
  assert.deepEqual(['#approval-flow-name', '#approval-remind-after', '#approval-remind-repeat', '#approval-smtp-host', '#approval-smtp-port',
                    '#approval-smtp-security', '#approval-smtp-username', '#approval-smtp-sender', '#approval-portal-url'].map(id => get(id).value),
                   ['外发审批', 60, 0, 'smtp.example.internal', 465, 'ssl', 'sfss', 'sfss@example.internal', 'https://red.example.internal']);   // 假 DOM 的输入框不会转成字符串
  assert.deepEqual(get('#approval-smtp-security').children.map(option => option.textContent), ['STARTTLS（587 等端口）', 'SSL/TLS（465 等端口）']);
  assert.match(get('#approval-password-status').textContent, /尚未就绪[\s\S]*stack\.sh smtp-password/);
  const levels = () => get('#approval-levels').children;
  const selectedName = row => (row.children[1].children[0].selectedOptions[0] || {}).value || '';
  assert.equal(levels().length, 2);
  assert.deepEqual(texts(levels()[0]).slice(0, 1), ['1']);
  assert.equal(selectedName(levels()[0]), '部门主管');
  assert.deepEqual(levels()[0].children[1].children[0].children.map(option => [option.value, option.selected, option.disabled]),
                   [['', false, false], ['部门主管', true, false], ['安全负责人', false, true]]);
  assert.deepEqual(levels()[0].children[2].children[0].children.map(option => [option.value, option.selected, option.textContent]),
                   [['alice', true, 'alice（alice@example.internal）'], ['bob', true, 'bob · 未设邮箱'], ['carol', false, 'carol · 已停用，未设邮箱']]);
  assert.deepEqual(levels()[1].children[2].children[0].children.slice(0, 2).map(option => [option.value, option.selected]),
                   [['sso-first-login', true], ['alice', false]]);                        // 还没登录过 SSO 的审批人不会被静默丢掉
  assert.deepEqual(texts(get('#approval-delivery-rows').children[0]), ['a.txt', '超时提醒', 'bob', '邮件', '已停止重试', '3', '该账号没有邮箱地址']);
  assert.deepEqual(texts(get('#approval-delivery-rows').children[1]).slice(0, 5), ['b.txt', '待审批通知', 'zs', '企业微信', '等待重试']);   // 渠道名来自 labels
  assert.deepEqual(texts(get('#approval-request-rows').children[0]), ['a.txt', 'alice', '审批中', '第 1/2 级（部门主管） · 待 alice、bob 处理',
    new Date(1700000000 * 1000).toLocaleString(), new Date(1700864000 * 1000).toLocaleString()]);
  assert.deepEqual(texts(get('#approval-request-rows').children[1]).slice(2, 4), ['已驳回', '第 1/2 级 · bob · 拒绝：缺少审批单号']);
  assert.deepEqual(texts(get('#approval-request-rows').children[2]).slice(2), ['已过期', '—', new Date(1700000000 * 1000).toLocaleString(), '—']);
  // 名称都用上了时先提示添加名称；添加自定义名称后再添加一级，自动选中新名称并保存
  get('#approval-level-add').listeners.click();
  assert.equal(levels().length, 2);
  assert.match(toasts.pop(), /先在“级别名称”里添加一个/);
  get('#approval-level-name-new').value = '第三级';
  get('#approval-level-name-add').listeners.click();
  get('#approval-level-add').listeners.click();
  assert.equal(levels().length, 3);
  const added = levels()[2];
  assert.equal(selectedName(added), '第三级');
  added.children[2].children[0].children.find(option => option.value === 'carol').selected = true;
  get('#approval-remind-after').value = '90';
  portals()[0].children[0].checked = false;                                             // 关掉绿区门户这个入口，随表单一起提交
  const save = makeNode('button'); save.type = 'submit';
  const flowForm = get('#approval-flow-form'); flowForm.replaceChildren(save);
  await flowForm.listeners.submit({preventDefault() {}, target: flowForm, submitter: save});
  assert.deepEqual(calls.filter(call => call.path === '/v1/admin/approval-workflow' && call.method === 'PUT').pop().json,
                   {enabled: true, name: '外发审批', remind_after_minutes: 90, remind_repeat_minutes: 0,
                    levels: [{name: '部门主管', approvers: ['alice', 'bob']}, {name: '安全负责人', approvers: ['sso-first-login']},
                             {name: '第三级', approvers: ['carol']}],
                    level_names: ['部门主管', '安全负责人', '第三级'],
                    portals: {green: false},
                    channels: {wecom: true, feishu: false, decision_url: 'https://approve.example.com'},
                    email: {notify: true, host: 'smtp.example.internal', port: 465, security: 'ssl', username: 'sfss',
                            sender: 'sfss@example.internal', portal_url: 'https://red.example.internal'}});
  assert.deepEqual([save.disabled, get('#approval-flow-status').textContent.slice(0, 7), get('#approval-flow-status').className], [false, '审批流程已保存', '']);
  assert.equal(calls.some(call => call.refreshed === 'admin'), true);
  assert.equal(levels().length, 2);                                                      // 保存后按接口返回的内容重新渲染
  // 删除级别后重新编号，并可移除不再使用的名称
  levels()[0].children[3].onclick();
  assert.deepEqual(levels().map(level => textOf(level.children[0])), ['1']);
  assert.equal(selectedName(levels()[0]), '安全负责人');
  get('#approval-level-name-list').children[0].children[1].onclick();                    // “部门主管”已不再被使用，可移除
  assert.deepEqual(get('#approval-level-name-list').children.map(chip => chip.children[0].textContent), ['安全负责人']);
  // 后端一次给出全部原因：逐条留在页面上，不重新读接口，也不丢掉已填内容
  const before = calls.length;
  replies['/v1/admin/approval-workflow'] = new Error('第 3 级的审批人“bad name!”不是合法的账号名; 启用的流程至少需要一个审批级别');
  await flowForm.listeners.submit({preventDefault() {}, target: flowForm, submitter: save});
  assert.equal(get('#approval-flow-status').textContent, '没有保存：第 3 级的审批人“bad name!”不是合法的账号名; 启用的流程至少需要一个审批级别');
  assert.equal(get('#approval-flow-status').className, 'is-error', 'a refused save is shown in the error colour, next to the button');
  assert.equal(toasts.pop().includes('bad name!'), true);
  assert.deepEqual([save.disabled, levels().length, calls.slice(before).some(call => call.refreshed === 'admin')], [false, 1, false]);
  // 口令文件就绪、没有未送到的邮件
  replies['/v1/admin/approval-workflow'] = flow(true);
  await ctx.loadApprovalFlow();
  assert.match(get('#approval-password-status').textContent, /^邮件口令文件已就绪/);
  assert.match(textOf(get('#approval-delivery-rows').children[0]), /没有未送到的通知/);
  assert.match(get('#approval-connector-status').textContent, /^审批连接器链路已配置/);

  // ---- 审批方式的下拉框与说明：选项、名称、顺序、置灰都来自实际生效的策略 ----
  const effective = {approval_providers: {local: '本地审批', wecom: '企业微信', workflow: '审批流程（平台内逐级审批）'},
                     approval_provider_order: ['local', 'wecom', 'workflow'],
                     directions: {outbound: {approval: {provider: 'workflow', workflow: {name: '外发审批', level_count: 2, ready: true}}}}};
  ctx.state.effectivePolicy = effective;
  ctx.renderApprovalProviders({approval_provider: 'workflow', local_approval_allowed: false});
  assert.deepEqual(get('#outbound-provider').children.map(option => [option.value, option.textContent, option.disabled]),
                   [['local', '本地审批', true], ['wecom', '企业微信', false], ['workflow', '审批流程（平台内逐级审批）', false]]);
  assert.deepEqual([get('#outbound-provider').value, get('#outbound-provider-note').textContent], ['workflow', '外发审批 · 2 级']);
  get('#outbound-provider').value = 'local'; get('#outbound-provider').listeners.change();
  assert.equal(get('#outbound-provider-note').textContent, '');
  get('#outbound-provider').value = 'workflow';
  effective.directions.outbound.approval.workflow.ready = false; get('#outbound-provider').listeners.change();
  assert.match(get('#outbound-provider-note').textContent, /流程未启用或没有级别，外发申请会被隔离/);
  ctx.renderApprovalProviders({approval_provider: 'local', local_approval_allowed: true});
  assert.equal(get('#outbound-provider').children[0].disabled, false);
  ctx.state.effectivePolicy = null;
  ctx.renderApprovalProviders(null);                                                     // 外发未部署：不留任何写死的选项
  assert.equal(get('#outbound-provider').children.length, 0);

  // ---- 账号的审批通知设置：邮箱与通知方式经管理接口保存；企业微信靠一次性绑定码，飞书按账号邮箱定位 ----
  replies['/v1/admin/users/alice'] = {status: 'updated'};
  replies['/v1/admin/users/alice/im-binding'] = {code: 'ABCD2345', channel: 'wecom', expires_at: 1700000600};
  const settle = () => new Promise(resolve => setImmediate(resolve));
  ctx.openUserNotifyDialog({username: 'alice', email: '  alice@example.internal ', notify_channel: 'email'});
  const notifyDialog = () => body.children.filter(child => child.tagName === 'DIALOG').pop();
  const opened = notifyDialog();
  assert.equal((await Promise.resolve([textOf(opened.children[0]), opened.open])).join('|'), '审批通知设置 · alice|true');
  const notifyForm = opened.children[1];
  const channelSelect = notifyForm.children[3].children[0];
  assert.deepEqual([notifyForm.children[0].children[0].value.trim(), channelSelect.selectedOptions[0].value, channelSelect.selectedOptions[0].textContent],
                   ['alice@example.internal', 'email', '邮件']);                                  // 通知方式的选项与名称都来自 labels
  channelSelect.value = 'email';                                                               // 假 DOM 不会自己算 select.value
  assert.match(textOf(notifyForm.children[1]), /^企业微信账号：未绑定/);
  notifyForm.children[1].children[2].onclick();                                                 // 生成企业微信绑定码
  await settle();
  assert.deepEqual(calls.filter(call => call.path && call.path.endsWith('/im-binding')).pop(), {path: '/v1/admin/users/alice/im-binding', method: 'POST', json: {channel: 'wecom'}});
  assert.match(textOf(notifyForm.children[1].children[1]), /绑定码 ABCD2345（.+ 前有效）。请 alice 在企业微信里向审批机器人发送：绑定 ABCD2345/);
  // 飞书按账号邮箱定位，不需要绑定码：这一行写明按哪个邮箱定位，没有可点的绑定码或清除；邮箱一改，文字跟着变
  const feishuStatus = form => form.children[2].children[0].textContent;
  assert.equal(feishuStatus(notifyForm), '飞书：按邮箱 alice@example.internal 定位');
  assert.equal(notifyForm.children[2].children[1].hidden, true);                              // “清除”：没有旧绑定时不显示
  assert.equal(calls.filter(call => call.path && call.path.endsWith('/im-binding') && call.json.channel === 'feishu').length, 0);
  notifyForm.children[0].children[0].value = 'new@example.internal'; notifyForm.children[0].children[0].listeners.input();
  assert.equal(feishuStatus(notifyForm), '飞书：按邮箱 new@example.internal 定位');
  notifyForm.children[0].children[0].value = '  alice@example.internal '; notifyForm.children[0].children[0].listeners.input();
  await notifyForm.listeners.submit({preventDefault() {}, target: notifyForm, submitter: null});
  assert.deepEqual(calls.filter(call => call.path === '/v1/admin/users/alice' && call.method === 'PUT').pop(), {path: '/v1/admin/users/alice', method: 'PUT', json: {email: 'alice@example.internal', notify_channel: 'email'}});
  assert.equal(toasts.pop(), '通知设置已保存');
  assert.equal(calls.some(call => call.refreshed === 'admin'), true);                            // 保存后刷新用户列表
  // 账号上已经直接指定了飞书账号（旧数据里的绑定）：如实显示并提供清除；清除后改按邮箱定位
  replies['/v1/admin/users/bob'] = {status: 'updated'};
  ctx.openUserNotifyDialog({username: 'bob', email: 'bob@example.internal', feishu_userid: 'ou_legacy'});
  const legacyForm = notifyDialog().children[1];
  assert.equal(feishuStatus(legacyForm), '飞书账号：已直接指定 ou_legacy（清除后改按邮箱定位）');
  assert.equal(legacyForm.children[2].children[1].hidden, false);                              // 有旧绑定：可以清除
  legacyForm.children[0].children[0].value = 'other@example.internal'; legacyForm.children[0].children[0].listeners.input();
  assert.match(feishuStatus(legacyForm), /^飞书账号：已直接指定 ou_legacy/);                  // 还没清除：仍按指定的账号
  legacyForm.children[2].children[1].onclick();                                                 // 清除
  await settle();
  assert.deepEqual(calls.filter(call => call.json && call.json.feishu_userid === '').pop(), {path: '/v1/admin/users/bob', method: 'PUT', json: {feishu_userid: ''}});
  assert.deepEqual([feishuStatus(legacyForm), legacyForm.children[2].children[1].hidden], ['飞书：按邮箱 other@example.internal 定位', true]);
  // ---- 敏感内容关键词（审批流程页）：关键词、内置规则、扫描范围与上限都来自接口；保存经 PUT，拿回规范化后的表 ----
  replies['/v1/admin/sensitive-keywords'] = {keywords: ['项目代号 A', 'orion-7'],
    builtin: [{key: 'phone', label: '手机号'}, {key: 'token', label: '口令或令牌'}], scan_limit: '8.0 MiB',
    limits: {keywords: 200, min_length: 2, max_length: 64}};
  await ctx.loadSensitiveKeywords();
  assert.equal(get('#sensitive-keywords').value, '项目代号 A\norion-7');
  assert.match(get('#sensitive-builtin-rules').textContent,
    /^始终检查的内置规则：手机号、口令或令牌。只检查文本类文件开头的 8\.0 MiB；最多 200 个关键词，每个 2 到 64 个字符。未命中只说明没撞上规则，不等于内容安全。$/);
  const keywordsForm = get('#sensitive-keywords-form');
  get('#sensitive-keywords').value = '  项目代号 A  \n\norion-7\n';
  const beforeKeywords = calls.length, saveButton = makeNode('button');
  await keywordsForm.listeners.submit({preventDefault() {}, target: keywordsForm, submitter: saveButton});
  assert.deepEqual(plain(calls.slice(beforeKeywords)), [{path: '/v1/admin/sensitive-keywords', method: 'PUT', json: {keywords: ['项目代号 A', 'orion-7']}}]);
  assert.equal([get('#sensitive-keywords').value, get('#sensitive-keywords-status').textContent, toasts.pop(), saveButton.disabled].join('|'),
               '项目代号 A\norion-7|已保存 2 个关键词，对新发起的审批生效。|敏感内容关键词已保存|false');
  replies['/v1/admin/sensitive-keywords'] = new Error('关键词“a”太短：至少 2 个字符，单个字符几乎处处命中');   // 后端的原因留在状态行里
  get('#sensitive-keywords').value = 'a';
  await keywordsForm.listeners.submit({preventDefault() {}, target: keywordsForm, submitter: saveButton});
  assert.match(get('#sensitive-keywords-status').textContent, /太短/);
  assert.equal(saveButton.disabled, false);

  // ---- 审批证据对话框：敏感内容检查的结果接在文件结构之后——只有类别、次数、行号 ----
  const dialogs = [];
  const evidenceContext = {outboundStatusNames: {}, scannerDetailNames: {}, formatSize: () => '1 KiB', formatScanDetail: () => '扫描：已通过',
    openEvidenceDialog: (title, lines) => {                             // 与页面里的一样：标题一段、正文一段
      const dialog = makeNode('dialog'), content = makeNode('div'); content.textContent = lines.join('\n');
      dialog.append(makeNode('h3'), content); dialogs.push(dialog); return dialog; },
    api: async () => ({file_type: '纯文本（text/plain，.txt）', facts: ['12 行文本，最长一行 40 个字符', '像程序源码或配置文本'],
                       sensitive: ['口令或令牌 2 处（第 3、9 行）', '只检查了文件开头的 8.0 MiB']})};
  vm.createContext(evidenceContext);
  vm.runInContext(code.slice(code.indexOf('function showApprovalEvidence('), code.indexOf('async function showOutboundPreview(')), evidenceContext);
  evidenceContext.showApprovalEvidence({id: 'w-9', filename: 'notes.txt', uploader: 'alice', size: 1024, sha256: 'ab'.repeat(32),
                                        media_type: 'text/plain', type_conflict: 0, purpose: '测试', approval_expires_at: 1700864000});
  await new Promise(resolve => setImmediate(resolve));                   // 等证据接口返回
  const evidenceBody = dialogs[0].children[1].textContent;
  assert.match(evidenceBody, /^文件：notes.txt\n[\s\S]*SHA-256：ababababab/);
  assert.match(evidenceBody, /文件结构：纯文本（text\/plain，\.txt）\n· 12 行文本，最长一行 40 个字符\n· 像程序源码或配置文本\n敏感内容：口令或令牌 2 处（第 3、9 行）；只检查了文件开头的 8\.0 MiB$/);
  console.log('Approval UI: to-do list, decision dialog, history, resubmission, workflow configuration and provider options come from backend APIs OK');
})().catch(error => { console.error(error); process.exitCode = 1; });

// ---- 访问来源卡片：各行的名称来自接口下发的 labels.access_policy，页面不写死；门户名单为空显示“不限制” ----
// “导向”只决定统一入口把访客送到哪个门户，“允许打开”决定哪些来源能打开门户本身。管理员要能在这张卡片上
// 看出某个门户是不是被限制了来源，以及另一个门户是不是没有限制。
(() => {
  const node = () => ({children: [], textContent: '', append(...items) { for (const item of items) this.children.push(item); },
                       replaceChildren() { this.children = []; }});
  const rows = node(), source = node();
  const words = {management: 'M', landing_green: 'LG', landing_red: 'LR', green_portal: 'GP', red_portal: 'RP', unrestricted: '不限制…'};
  const scope = {$: id => (id === '#access-policy-rows' ? rows : id === '#access-policy-source' ? source : undefined),
                 document: {createElement: () => node()}, state: {labels: {access_policy: words}}};
  vm.createContext(scope);
  // 只加载这三个函数：emptyRow 占两行，cell 一行，renderAccessPolicy 到下一个函数为止
  const firstLine = marker => { const at = code.indexOf(marker); assert.ok(at >= 0, marker); return code.slice(at, code.indexOf('\n', at)); };
  const at = code.indexOf('function emptyRow(');
  const atRender = code.indexOf('function renderAccessPolicy(policy){');
  assert.ok(at >= 0 && atRender >= 0, 'renderAccessPolicy and emptyRow exist');
  const emptyRow = code.slice(at, code.indexOf('\n', code.indexOf('\n', at) + 1));
  vm.runInContext([emptyRow, firstLine('function cell('), code.slice(atRender, code.indexOf('function zoneCell(', atRender))].join('\n'), scope);
  const text = () => rows.children.map(tr => tr.children.map(td => td.textContent).join('=')).join(' | ');
  scope.renderAccessPolicy({recorded: true, management_source_cidrs: ['10.0.0.0/8'], green_portal_cidrs: [], red_portal_cidrs: []});
  assert.equal(text(), 'M=10.0.0.0/8');                                   // 没有导向名单，也没有门户被限制：只有管理来源一行
  scope.renderAccessPolicy({recorded: true, management_source_cidrs: ['10.0.0.0/8'], landing_red_cidrs: ['10.2.0.0/24'],
                            green_portal_cidrs: [], red_portal_cidrs: ['10.3.0.0/16', '10.4.0.0/16']});
  assert.equal(text(), 'M=10.0.0.0/8 | LG=— | LR=10.2.0.0/24 | GP=不限制… | RP=10.3.0.0/16, 10.4.0.0/16');
  assert.equal(source.textContent, '保存在数据库');
  scope.state.labels = {};                                                // 接口没给名称：页面不自己编一行字出来
  scope.renderAccessPolicy({recorded: false, management_source_cidrs: ['10.0.0.0/8'], red_portal_cidrs: ['10.3.0.0/16']});
  assert.equal([text(), source.textContent].join(' | '), '=10.0.0.0/8 | =— | =10.3.0.0/16 | 尚未写入数据库，当前使用部署时的初始值');
  for (const word of ['管理台，以及统一入口的 /admin', '统一入口首页 · 导向绿区门户', '统一入口首页 · 导向红区门户',
                      '绿区门户 · 允许打开的来源', '红区门户 · 允许打开的来源']) {
    assert.equal(code.includes(`"${word}"`) || code.includes(`'${word}'`), false, `app.js must not hardcode "${word}"`);   // 名称只在 labels.py 里
  }
  console.log('Access policy card: row titles come from labels.access_policy and an empty portal list reads as unrestricted OK');
})();

// ---- 存储空间（存储管理页）：占用比例、明细、提醒横幅与提醒阈值 ----
// 占用比例按“总容量 − 安全余量”算，数字全部来自 /v1/admin/storage-config 的 space；提醒阈值经 PUT /v1/admin/storage-alert
// 保存并立即生效。横幅的数据来自 /v1/me（只有平台管理员拿到）和仪表盘的总览，退出登录时收起。
(async () => {
  const html = fs.readFileSync(`${__dirname}/../src/sfss/web/index.html`, 'utf8');
  const start = html.indexOf('<section id="page-storage-mgmt"');
  const section = html.slice(start, html.indexOf('</section>', start));
  for (const id of ['storage-space-card', 'storage-usage-fill', 'storage-space-percent', 'storage-total', 'storage-consumed',
                    'storage-free', 'storage-available', 'storage-space-detail', 'storage-alert-form', 'storage-alert-percent', 'storage-alert-status'])
    assert.ok(section.includes(`id="${id}"`), id);
  assert.ok(section.indexOf('id="storage-space-card"') < section.indexOf('id="storage-bucket-rows"'), 'the space card comes before the bucket table');
  assert.match(section, /role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0" aria-labelledby="storage-space-percent"/,
    'the bar tells assistive technology its value');
  assert.match(section, /<input id="storage-alert-percent" type="number" min="1" max="99" step="1" required>/);
  assert.match(section, /<button class="secondary" type="submit">保存提醒阈值<\/button>/, 'one primary button per area: the page already has 保存存储配置');
  const bannerAt = html.indexOf('<div id="storage-alert-banner"');
  const banner = html.slice(bannerAt, html.indexOf('</div>', bannerAt) + 6);
  assert.match(banner, /class="storage-alert-banner" role="alert" hidden/, 'hidden until the data says otherwise; announces itself as an alert');
  assert.ok(bannerAt < html.indexOf('class="page-head"'), 'the banner sits above the page head, outside every .page section');
  assert.match(banner, /<button id="storage-alert-open" class="secondary" type="button">查看存储管理<\/button>/);
  assert.doesNotMatch(section + banner, /\sstyle="/, 'no inline style attribute: the CSP forbids it (the bar is filled through the element’s style property)');
  assert.match(code, /applyStorageAlert\(me\.storage_alert\)/);                       // /v1/me
  assert.match(code, /applyStorageAlert\(data\.storage\);/);                          // 仪表盘的总览
  assert.match(code, /const data=await api\("\/v1\/admin\/storage-config"\);\s*renderStorageSpace\(data\.space\);/,
    'the storage page renders the space data it loads');
  assert.match(code.slice(code.indexOf('function logout(){'), code.indexOf('\n', code.indexOf('function logout(){'))), /banner\.hidden=true/,
    'the banner goes away when the administrator signs out');

  // ---- 行为：假 DOM 里执行真实的渲染函数与表单处理器 ----
  const makeNode = () => { const node = {hidden: false, value: '', textContent: '', className: '', style: {}, attributes: {}, listeners: {},
    classList: {toggle(name, on) { const names = new Set(node.className.split(' ').filter(Boolean)); on ? names.add(name) : names.delete(name); node.className = [...names].join(' '); }},
    setAttribute(name, value) { node.attributes[name] = value; },
    addEventListener(type, listener) { node.listeners[type] = listener; }};
    return node; };
  const els = new Map(); const get = id => { if (!els.has(id)) els.set(id, makeNode()); return els.get(id); };
  const calls = [], shown = []; let reply;
  const plain = value => JSON.parse(JSON.stringify(value));   // vm 是另一个 realm，先归一化再比较
  const ctx = {$: get, state: {}, showPage: page => shown.push(page),
    api: async (path, options = {}) => { calls.push({path, method: options.method || 'GET', json: options.json});
      if (reply instanceof Error) throw reply; return reply; }};
  const line = marker => code.slice(code.indexOf(marker), code.indexOf('\n', code.indexOf(marker)));
  vm.createContext(ctx);
  vm.runInContext(line('function applyStorageAlert(') + '\n' + line('function formatCapacity(') + '\n' +
    code.slice(code.indexOf('/* ---- 存储空间（存储管理页）'), code.indexOf('// Refresh the visible page while visible')), ctx);

  const GiB = 1024 ** 3;
  const space = (used, threshold, alert) => ({total_bytes: 200 * GiB, used_bytes: used * GiB, free_bytes: (200 - used) * GiB,
    reserve_bytes: 100 * GiB, available_bytes: Math.max(0, 100 - used) * GiB, capacity_bytes: 100 * GiB,
    consumed_bytes: used * GiB, used_percent: used, alert_percent: threshold, alert});
  const texts = () => ['#storage-total', '#storage-consumed', '#storage-free', '#storage-available'].map(id => get(id).textContent);
  get('#storage-usage-fill').className = 'storage-usage-fill';                     // 页面里这个元素自带的类
  ctx.renderStorageSpace(space(100, 80, true));
  const fill = get('#storage-usage-fill');
  assert.deepEqual([fill.style.width, fill.attributes['aria-valuenow'], fill.className.split(' ').sort()], ['100%', '100', ['is-alert', 'storage-usage-fill']]);
  assert.deepEqual([get('#storage-space-percent').textContent, get('#storage-space-percent').className], ['100%', 'is-alert'], 'text and colour both mark the alert');
  assert.deepEqual(texts(), ['200.0 GB', '100.0 GB', '100.0 GB', '0 B']);
  assert.equal(get('#storage-space-detail').textContent, '安全余量 100.0 GB 不用来放文件（空余低于它时上传被拒）；文件可用空间 100.0 GB，已占用 100%，已达到提醒阈值');
  assert.equal(get('#storage-alert-percent').value, 80);
  assert.deepEqual([get('#storage-alert-banner').hidden, get('#storage-alert-text').textContent, ctx.state.storageAlert.used_percent],
    [false, '文件所在磁盘已占用 100%（提醒阈值 80%），到 100% 时上传会被拒绝。', 100]);
  ctx.renderStorageSpace(space(42, 80, false));                                       // 低于阈值：不再标红，横幅收起
  assert.deepEqual([fill.style.width, fill.className, get('#storage-space-percent').className, get('#storage-alert-banner').hidden], ['42%', 'storage-usage-fill', '', true]);
  assert.deepEqual(texts(), ['200.0 GB', '42.0 GB', '158.0 GB', '58.0 GB']);
  assert.equal(get('#storage-space-detail').textContent, '安全余量 100.0 GB 不用来放文件（空余低于它时上传被拒）；文件可用空间 100.0 GB，已占用 42%，提醒阈值 80%');
  ctx.renderStorageSpace(undefined);                                                  // 接口没给：保持上一次的内容，不报错
  assert.equal(get('#storage-space-percent').textContent, '42%');

  ctx.applyStorageAlert(null);                                                        // /v1/me：普通用户拿不到这一项
  assert.deepEqual([get('#storage-alert-banner').hidden, ctx.state.storageAlert], [true, null]);
  ctx.applyStorageAlert({alert: true, used_percent: 91, alert_percent: 85});
  assert.equal(get('#storage-alert-text').textContent, '文件所在磁盘已占用 91%（提醒阈值 85%），到 100% 时上传会被拒绝。');
  get('#storage-alert-open').listeners.click();
  assert.deepEqual(shown, ['storage-mgmt']);

  // ---- 提醒阈值：保存走 PUT，拿回的空间数据重新渲染；被拒绝的原因留在按钮旁 ----
  reply = {percent: 85, space: space(91, 85, true)};
  get('#storage-alert-percent').value = '85';
  await get('#storage-alert-form').listeners.submit({preventDefault() {}});
  assert.deepEqual(plain(calls.pop()), {path: '/v1/admin/storage-alert', method: 'PUT', json: {percent: 85}});
  assert.deepEqual([get('#storage-alert-status').textContent, get('#storage-alert-status').className, get('#storage-alert-percent').value,
                    get('#storage-alert-banner').hidden], ['提醒阈值已保存为 85%，立即生效。', '', 85, false]);
  reply = new Error('storage alert threshold must be between 1 and 99');
  get('#storage-alert-percent').value = '';                                           // 空着提交：交给后端拒绝，页面把原因说出来
  await get('#storage-alert-form').listeners.submit({preventDefault() {}});
  assert.deepEqual([plain(calls.pop().json), get('#storage-alert-status').textContent, get('#storage-alert-status').className],
    [{percent: 0}, 'storage alert threshold must be between 1 and 99', 'is-error']);
  assert.deepEqual([get('#storage-space-percent').textContent, get('#storage-alert-banner').hidden], ['91%', false], 'a refused save leaves the page as it was');
  console.log('Storage space: usage against the capacity left after the reserve, alert banner and threshold saving come from backend APIs OK');
})().catch(error => { console.error(error); process.exitCode = 1; });

// ---- 配置待应用的提示条：封存配置改过后，管理台顶部持续写明原因和要在服务器上做的三步 ----
// 数据来自 /v1/me 的 configuration_state（只有平台管理员拿到），文字来自 labels.configuration_state。保存了要停服才生效的
// 配置（接口返回 restart_required）后立即重新读取 /v1/me；数据区门户把那句英文报错换成中文。此前只有一个几秒就消失的提示。
(async () => {
  const html = fs.readFileSync(`${__dirname}/../src/sfss/web/index.html`, 'utf8');
  const at = html.indexOf('<div id="config-state-banner"');
  assert.ok(at > 0, 'the page has the banner');
  const banner = html.slice(at, html.indexOf('</div>', at) + 6);
  assert.match(banner, /class="config-state-banner" role="alert" hidden/, 'hidden until the data says otherwise; announces itself as an alert');
  for (const id of ['config-state-title', 'config-state-impact', 'config-state-reasons', 'config-state-changes', 'config-state-fix', 'config-state-commands'])
    assert.ok(banner.includes(`id="${id}"`), id);
  assert.ok(at < html.indexOf('<div id="storage-alert-banner"') && at < html.indexOf('class="page-head"'),
    'above the storage alert and the page head, outside every .page section');
  assert.doesNotMatch(banner, /\sstyle="/, 'no inline style attribute');
  assert.match(code, /applyConfigurationState\(me\.configuration_state\)/);
  const apiCode = code.slice(code.indexOf('async function api(path, options={}){'), code.indexOf('async function findSessionEntrance('));
  assert.match(apiCode, /data\.restart_required===true\) void refreshRuntimeState\(\)/);
  assert.match(code.slice(code.indexOf('function logout(){'), code.indexOf('\n', code.indexOf('function logout(){'))), /configBanner\.hidden=true/, 'it goes away when the administrator signs out');
  // 退出登录后整页重载：上一位用户的管理数据不留在页面和模块状态里（2026-12 的安全审计）。只在本页登录过人时才重载，
  // 行为由下面「退出登录与 401」一段执行。
  assert.match(code.slice(code.indexOf('function logout(){'), code.indexOf('\n', code.indexOf('function logout(){'))), /if\(signedIn&&[^;]*location\.replace\(location\.pathname\)/,
    'signing out reloads the page, but only when somebody had signed in');

  // ---- 行为：假 DOM 里执行真实的渲染函数 ----
  const makeNode = () => ({hidden: false, value: '', textContent: '', className: '', children: [],
    append(...items) { this.children.push(...items); }, replaceChildren() { this.children = []; }});
  const els = new Map(); const get = id => { if (!els.has(id)) els.set(id, makeNode()); return els.get(id); };
  const textOf = el => el.children.length ? el.children.map(textOf).join('') : (el.textContent || '');
  const words = {title: '配置已修改，尚未生效', impact: '在生效之前，上传、下载等传输操作都会被拒绝；管理台的查看和修改不受影响。',
    fingerprint: '封存配置改过了，还没有停服重新封存。', scanner_policy: '病毒扫描的文件数上限改过了。', secret: '运行时秘密文件的校验没有通过。',
    artifact: '受信的运行时文件发生了变化。', fix_by_reseal: '请在服务器上依次执行下面三步：', fix_by_operator: '请交给主机运维排查。',
    changes: '本次启动以来的配置修改', no_change_record: '没有管理台的修改记录。', commands: ['./stack.sh stop', './manage.sh fingerprint', './stack.sh start'],
    user_message: '系统配置正在更新，暂时无法传输，请稍后再试；持续出现时请联系管理员。'};
  const ctx = {$: get, state: {labels: {configuration_state: words}}, actionNames: {'admin.content_types.update': '修改内容类型白名单'},
    document: {createElement: () => makeNode(), createTextNode: text => Object.assign(makeNode(), {textContent: text})}};
  vm.createContext(ctx);
  const from = code.indexOf('function applyConfigurationState(');
  vm.runInContext(code.slice(from, code.indexOf('\n}\n', from) + 3), ctx);
  const pending = {accepted: false, started_at: 1797660000, reasons: [{kind: 'fingerprint', detail: 'effective configuration fingerprint drifted'}],
                   changes: [{action: 'admin.content_types.update', actor: 'wangwei1', timestamp: 1797668709}]};
  ctx.applyConfigurationState(pending);                                       // 保存了内容类型白名单，还没停服重新封存
  assert.deepEqual([get('#config-state-banner').hidden, get('#config-state-title').textContent, get('#config-state-impact').textContent],
    [false, words.title, words.impact]);
  const reasons = get('#config-state-reasons').children;
  assert.deepEqual([reasons.length, textOf(reasons[0].children[0]), reasons[0].children[1].textContent],
    [1, words.fingerprint, 'effective configuration fingerprint drifted'], 'the reason in people’s words, the technical detail in small print');
  assert.equal(get('#config-state-changes').textContent, `${words.changes}：修改内容类型白名单（wangwei1，${new Date(1797668709 * 1000).toLocaleString()}）`);
  assert.deepEqual([get('#config-state-fix').textContent, get('#config-state-commands').hidden, get('#config-state-commands').children.map(textOf)],
    [words.fix_by_reseal, false, words.commands]);
  assert.equal(ctx.state.configurationState, pending);
  ctx.applyConfigurationState({accepted: false, reasons: [{kind: 'secret', detail: 'manifest HMAC secret binding does not match'}], changes: []});
  assert.deepEqual([textOf(get('#config-state-reasons').children[0].children[0]), get('#config-state-fix').textContent,
                    get('#config-state-commands').hidden, get('#config-state-commands').children.length, get('#config-state-changes').textContent],
    [words.secret, words.fix_by_operator, true, 0, words.no_change_record], 'a problem a reseal cannot fix does not offer the three steps');
  ctx.applyConfigurationState({accepted: true, reasons: [], changes: []});
  assert.deepEqual([get('#config-state-banner').hidden, ctx.state.configurationState], [true, null]);
  ctx.applyConfigurationState(undefined);                                     // 普通用户拿不到这一项
  assert.equal(get('#config-state-banner').hidden, true);

  // ---- api()：那句英文换成中文；保存了要停服才生效的配置后立即重新读取 /v1/me ----
  const plain = value => JSON.parse(JSON.stringify(value));   // vm 是另一个 realm，先归一化再比较
  const applied = [], calls = []; let reply;
  const apiContext = {state: {token: 't', labels: {configuration_state: words}}, portal: 'admin', Headers, location: {}, zoneNames: {},
    logout: () => {}, findSessionEntrance: async () => null, toast: () => {}, applyServerDirectory: me => applied.push(me),
    fetch: async (path, options) => { calls.push([path, options.method || 'GET']); return reply(path); }};
  vm.createContext(apiContext);
  vm.runInContext(apiCode, apiContext);
  const json = (status, body) => ({status, ok: status >= 200 && status < 300, json: async () => body});
  reply = () => json(503, {error: 'production runtime configuration is not in the accepted state'});
  await assert.rejects(apiContext.api('/v1/objects'), error => error.message === words.user_message);
  apiContext.state.labels = {};                                               // 还没拿到词汇：保留后端的原样
  await assert.rejects(apiContext.api('/v1/objects'), error => /not in the accepted state/.test(error.message));
  reply = () => json(503, {error: 'something else'});
  await assert.rejects(apiContext.api('/v1/objects'), error => error.message === 'something else');   // 别的报错不受影响
  reply = path => json(200, path === '/v1/me' ? {username: 'admin', configuration_state: pending} : {restart_required: true});
  assert.deepEqual(plain(await apiContext.api('/v1/admin/content-types', {method: 'PUT', json: {custom_types: []}})), {restart_required: true});
  await new Promise(resolve => setImmediate(resolve));                        // 刷新不阻塞保存的返回
  assert.deepEqual(calls.slice(-2).map(call => call[0]), ['/v1/admin/content-types', '/v1/me']);
  assert.deepEqual([applied.length, applied[0].configuration_state.accepted], [1, false]);
  calls.length = 0; reply = () => json(200, {restart_required: false});
  await apiContext.api('/v1/admin/roles', {method: 'PUT', json: {}}); await new Promise(resolve => setImmediate(resolve));
  assert.equal(calls.length, 1, 'a save that takes effect at once does not re-read /v1/me');
  console.log('Configuration pending banner: reasons, changes since the start and the three host steps come from /v1/me and labels; the 503 is translated OK');
})().catch(error => { console.error(error); process.exitCode = 1; });

// ---- 审计日志：筛选与导出（2026-12-21）----
// 此前页面只有最近 500 条、不能筛选，要完整的只能停服后在主机上 export-audit。条件经 GET /v1/admin/audit 的查询串交给
// 后端；动作、结果、区域的选项来自 /v1/me 的 labels（页面不写死）；导出走同一组条件的 format=csv，不经只处理 JSON 的 api()。
(async () => {
  const html = fs.readFileSync(`${__dirname}/../src/sfss/web/index.html`, 'utf8');
  const at = html.indexOf('<section id="page-governance-audit"');
  assert.ok(at > 0, 'the page has the audit section');
  const section = html.slice(at, html.indexOf('</section>', at));
  for (const id of ['audit-filter-form', 'audit-filter-action', 'audit-filter-actor', 'audit-filter-outcome', 'audit-filter-zone',
                    'audit-filter-since', 'audit-filter-until', 'audit-filter-reset', 'audit-export', 'audit-count', 'admin-audit-rows'])
    assert.ok(section.includes(`id="${id}"`), id);
  assert.match(section, /<form id="audit-filter-form" class="card config-form">/, 'the filters are a form: Enter in a field applies them');
  assert.equal((section.match(/class="primary"/g) || []).length, 1, 'one primary button in the area');
  assert.match(section, /<button class="primary" type="submit">筛选<\/button>/);
  for (const id of ['audit-filter-action', 'audit-filter-outcome', 'audit-filter-zone'])
    assert.ok(section.includes(`<select id="${id}"><option value="">全部</option></select>`), `${id} starts with the single "全部" option`);
  assert.doesNotMatch(section, /option value="(scan\.complete|success|green|object\.upload)"/, 'the options come from the labels, not from the page');
  assert.doesNotMatch(section, /\sstyle="/);

  // ---- 行为：假 DOM 里执行真实的取数、渲染与导出 ----
  const makeNode = () => ({hidden: false, value: '', textContent: '', className: '', children: [], listeners: {}, disabled: false, colSpan: 0,
    append(...items) { this.children.push(...items); }, replaceChildren() { this.children = []; }, remove() { this.removed = true; },
    addEventListener(type, listener) { this.listeners[type] = listener; }, click() { this.clicked = true; }});
  const els = new Map(); const get = id => { if (!els.has(id)) els.set(id, makeNode()); return els.get(id); };
  const textOf = el => el.children.length ? el.children.map(textOf).join('') : (el.textContent || '');
  const names = {audit_actions: {'object.upload': '上传文件', 'object.download': '下载文件'}, audit_outcomes: {'success': '成功', 'denied': '已拒绝'},
                 audit_places: {maintenance: '维护任务', local: '本机操作'}, zones: {green: '绿区', red: '红区'}};
  const plain = value => JSON.parse(JSON.stringify(value));   // vm 是另一个 realm，先归一化再比较
  const calls = [], fetches = [], toasts = [], created = [], revoked = [];
  let reply, fetchReply, resets = 0;
  const body = makeNode();
  const ctx = {$: get, state: {token: 't'}, portal: 'admin',
    actionNames: names.audit_actions, auditOutcomes: names.audit_outcomes, zoneNames: names.zones, auditPlaces: names.audit_places,
    api: async path => { calls.push(path); if (reply instanceof Error) throw reply; return reply; },
    fetch: async (path, options) => { fetches.push(plain({path, options})); return fetchReply; },
    URL: {createObjectURL: blob => { created.push(blob); return 'blob:sfss'; }, revokeObjectURL: url => revoked.push(url)},
    URLSearchParams, setTimeout: fn => fn(), toast: message => toasts.push(message), showAuditDetail: () => {},
    document: {createElement: () => makeNode(), body}};
  get('#audit-filter-form').reset = () => { resets++; };
  const line = marker => code.slice(code.indexOf(marker), code.indexOf('\n', code.indexOf(marker)));
  const settle = () => new Promise(resolve => setImmediate(resolve));
  vm.createContext(ctx);
  vm.runInContext([line('function cell('), line('function actionButton(')].join('\n') + '\n' + line('function renderEvents(') + '\n' +
    code.slice(code.indexOf('/* ---- 审计日志：筛选与导出'), code.indexOf('/* 通道规则表')), ctx);

  // 取数：选项从词汇填充（按名称排序），表格与计数随之更新
  const event = {timestamp: 1797000000, actor: 'alice', action: 'object.upload', outcome: 'success', source_zone: 'green', object_id: 'abcdef123456789', details: '{}'};
  reply = {events: [event], filters: {}, limit: 500};
  await ctx.loadAudit();
  assert.deepEqual(calls, ['/v1/admin/audit']);
  // 选项从词汇填充：先按名称排序，但这里只断言集合（中文排序的具体次序随环境，不该让测试依赖它）
  assert.deepEqual(get('#audit-filter-action').children.slice(0, 1).map(option => [option.value, option.textContent]), [['', '全部']]);
  assert.deepEqual(new Set(get('#audit-filter-action').children.map(option => option.value)), new Set(['', 'object.download', 'object.upload']));
  assert.deepEqual(new Set(get('#audit-filter-outcome').children.map(option => [option.value, option.textContent])), new Set([['', '全部'], ['success', '成功'], ['denied', '已拒绝']]));
  assert.deepEqual(new Set(get('#audit-filter-zone').children.map(option => option.value)), new Set(['', 'maintenance', 'local', 'green', 'red']));
  const row = get('#admin-audit-rows').children[0];
  assert.deepEqual(textOf(row.children[1]), 'alice'); assert.equal(textOf(row.children[2]), '上传文件');        // 名称来自词汇
  assert.equal(textOf(row.children[5]), 'abcdef12'); assert.equal(textOf(row.children[6].children[0]), '查看原因 / 详情');
  assert.equal(get('#audit-count').textContent, '1 条（最近的）；一次最多显示 500 条，更早的请缩小时间范围或导出');

  // 筛选：表单里的条件变成查询串（起止时间换成纪元秒），提交后立即重新取数
  get('#audit-filter-action').value = 'object.upload'; get('#audit-filter-actor').value = '  alice ';
  get('#audit-filter-since').value = '2026-02-10T08:00'; get('#audit-filter-outcome').value = '';
  reply = {events: [event], filters: {action: 'object.upload', actor: 'alice', since: Math.floor(new Date('2026-02-10T08:00').getTime() / 1000)}, limit: 500};
  let applied = null;
  get('#audit-filter-form').listeners.submit({preventDefault() { applied = true; }});
  assert.equal(applied, true);
  await settle();
  const since = Math.floor(new Date('2026-02-10T08:00').getTime() / 1000);           // datetime-local 是浏览器的本地时间
  assert.equal(calls.pop(), `/v1/admin/audit?action=object.upload&actor=alice&since=${since}`);   // 空的条件不进查询串；操作者去掉了首尾空格
  assert.match(get('#audit-count').textContent, /^1 条（已按条件筛选）/);
  assert.equal(get('#audit-filter-action').value, 'object.upload');                 // 重新填充选项后保留已选的条件

  // 清除条件：回到没有条件的列表
  reply = {events: [event], filters: {}, limit: 500};
  get('#audit-filter-reset').listeners.click();
  assert.deepEqual([plain(ctx.state.auditFilters), resets], [{}, 1]);
  await settle();
  assert.equal(calls.pop(), '/v1/admin/audit');
  assert.match(get('#audit-count').textContent, /^1 条（最近的）/);

  // 导出：同一组条件加 format=csv，不走 api()；令牌会话带 Authorization，Cookie 会话靠同源请求
  ctx.state.auditFilters = {action: 'object.upload', actor: 'alice', until: ''};
  fetchReply = {ok: true, blob: async () => 'CSV'};
  await ctx.exportAudit();
  assert.deepEqual(fetches.pop(), {path: '/v1/admin/audit?action=object.upload&actor=alice&format=csv',
    options: {headers: {Accept: 'text/csv', Authorization: 'Bearer t', 'X-SFSS-Gateway-Role': 'admin'}, credentials: 'same-origin'}});
  const link = body.children.pop();
  assert.deepEqual([created, [link.href, link.clicked, link.removed], revoked], [['CSV'], ['blob:sfss', true, true], ['blob:sfss']]);
  assert.match(link.download, /^sfss-audit-\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}\.csv$/);
  assert.equal(toasts.pop(), '审计日志已导出');
  ctx.state.token = '';
  await ctx.exportAudit();
  assert.equal(fetches.pop().options.headers.Authorization, undefined);
  // 后端拒绝（例如超过导出上限）：原因说给操作者听，按钮恢复可用
  fetchReply = {ok: false, status: 413, json: async () => ({error: 'too many events for one export; narrow the filter'})};
  await ctx.exportAudit();
  assert.equal(toasts.pop(), 'too many events for one export; narrow the filter');
  assert.equal([get('#audit-export').disabled, body.children.length, created.length].join('|'), 'false|1|2');   // 两次成功的导出各建了一个下载链接

  // 取数失败：原因显示在表格里
  reply = new Error('请求失败 (503)');
  await ctx.loadAudit();
  assert.deepEqual([textOf(get('#admin-audit-rows').children[0]), get('#admin-audit-rows').children[0].children[0].colSpan, get('#audit-count').textContent],
    ['审计事件加载失败：请求失败 (503)', 7, '—']);
  console.log('Audit log: filters go to the server as a query string, options come from the labels, CSV export shares the filters OK');
})().catch(error => { console.error(error); process.exitCode = 1; });

// ---- 退出登录与 401：没登录过的页面不重载（2026-12-24）----
// logout() 末尾的整页重载是为了清掉上一位用户的数据；api() 遇到 401 也调用它，而未登录打开页面时 /v1/me 就是 401。
// REL-2026.12.23-02 没有区分这两种情形，三个门户一直“启动 → 401 → 重载”，谁都登录不了，当天回退。当时只有一条按文本
// 匹配的断言，这段行为没有被执行过。这里在假 DOM 里执行真实的 api()、findSessionEntrance()、logout()、performLogout()
// 和页面启动那一段；真实浏览器里的检查是发布工具目录的 page-checks/logout-loop-check.py。
(async () => {
  const oneLine = start => code.slice(code.indexOf(start), code.indexOf('\n', code.indexOf(start)) + 1);
  const block = start => { const at = code.indexOf(start); return code.slice(at, code.indexOf('\n}\n', at) + 3); };
  const bootAt = code.indexOf('(async()=>{\n  // 恢复会话');
  assert.ok(bootAt > 0, 'the start-up block is where this test expects it');
  const startUp = code.slice(bootAt, code.indexOf('\n})();', bootAt) + '\n})();'.length);
  const makeNode = () => ({hidden: true, value: '', textContent: ''});
  const els = new Map(); const get = selector => { if (!els.has(selector)) els.set(selector, makeNode()); return els.get(selector); };
  const storage = new Map(), calls = [], reloads = [];
  let status = 401;                                   // 每个请求的应答状态，按情形改
  const ctx = { $: get, Headers, portal: 'admin', zoneNames: {}, location: {pathname: '/', replace: url => reloads.push(url)},
    sessionStorage: {getItem: key => storage.get(key) ?? null, setItem: (key, value) => storage.set(key, String(value)),
                      removeItem: key => storage.delete(key)},
    fetch: async (path, options) => { calls.push([path, (options.method || 'GET').toUpperCase()]);
      return {status, ok: status < 400, json: async () => ({error: 'authentication failed'})}; },
    applyAuthBackend: () => {}, applyServerDirectory: () => {}, toast: () => {},
    loadHealth: async () => {}, renderConsole: async () => {} };
  const fresh = () => ({token: '', cookieSession: false, user: '', globalAdmin: false, approver: false, approvalApprover: false,
                        storageAlert: null, configurationState: null, sessionGeneration: 0});
  ctx.state = fresh();
  vm.createContext(ctx);
  vm.runInContext(['function showLogin(){', 'function clearLoginForm(){', 'function showApp(){', 'function logout(){',
                   'async function performLogout(){'].map(oneLine).concat([block('function setApprovalBadge(count){'),
                   block('async function findSessionEntrance(){'),
                   code.slice(code.indexOf('async function api(path, options={}){'), code.indexOf('async function findSessionEntrance('))]).join('\n'), ctx);
  const open = async () => { await vm.runInContext(startUp, ctx); };          // 页面启动那一段（立即执行的异步函数）

  // 未登录打开页面：请求一次会话，得到 401，停在登录框，不重载。
  calls.length = 0; await open();
  assert.deepEqual([reloads.length, calls, get('#login-view').hidden, get('#app-view').hidden],
                   [0, [['/v1/me', 'GET']], false, true], 'a page nobody has signed in to asks for the session once and stays on the login form');

  // sessionStorage 里留着已经失效的令牌：哪个门户都不认 → 清掉令牌、停在登录框，也不重载。
  calls.length = 0; storage.set('sfss_token', 'stale'); ctx.state = Object.assign(fresh(), {token: 'stale'});
  await open();
  assert.deepEqual([reloads.length, ctx.state.token, storage.has('sfss_token'), get('#login-view').hidden],
                   [0, '', false, false], 'an expired token left in the browser is dropped without a reload');

  // 已登录（Cookie 会话）后会话失效：重载一次；重载之后 /v1/me 仍是 401，就停在登录框，不再重载。
  status = 401; Object.assign(ctx.state, {user: 'wangwei1', cookieSession: true});
  const generation = ctx.state.sessionGeneration;     // 每丢弃一个会话加一：正在加载的旧数据到了也不再上屏
  await assert.rejects(ctx.api('/v1/objects'), error => /用户名或密码错误|登录已失效/.test(error.message));
  assert.deepEqual([reloads, ctx.state.user, ctx.state.cookieSession, ctx.state.sessionGeneration],
                   [['/'], '', false, generation + 1], 'a page where somebody had signed in reloads exactly once and forgets the user');
  calls.length = 0; await open();
  assert.deepEqual([reloads.length, calls, get('#login-view').hidden], [1, [['/v1/me', 'GET']], false], 'after that reload the page settles on the login form');

  // 口令错误：显示提示，不重载（重载会清掉刚输入的内容）。
  reloads.length = 0;
  await assert.rejects(ctx.api('/v1/auth/login', {method: 'POST', json: {username: 'admin', password: 'wrong'}}),
                       error => error.message === '用户名或密码错误');
  assert.deepEqual(reloads, [], 'a wrong password keeps the page and the form');

  // 主动退出：通知服务端，再重载一次。
  status = 204; Object.assign(ctx.state, {user: 'admin', token: 't'}); storage.set('sfss_token', 't'); calls.length = 0;
  await ctx.performLogout();
  assert.deepEqual([calls, reloads, storage.has('sfss_token'), ctx.state.user],
                   [[['/v1/auth/logout', 'POST']], ['/'], false, ''], 'signing out tells the server, drops the token and reloads once');

  // 撤销自己的会话、撤销全部人工会话，也是把自己登出：都走 logout()，不再只清令牌。
  assert.match(oneLine('async function revokeUserSessions('), /if\(username===state\.user\)\{logout\(\);return;\}/);
  assert.match(oneLine('$("#revoke-all-sessions").onclick='), /confirmation:phrase\}\}\);logout\(\);\}catch/);
  assert.doesNotMatch(code, /removeItem\("sfss_token"\);state\.token="";showLogin\(\)/, 'nowhere else signs out without logout()');
  console.log('Sign-out and 401: a page nobody signed in to never reloads; a signed-in page reloads exactly once OK');
})().catch(error => { console.error(error); process.exitCode = 1; });

// ---- 结构守卫：脚本查找的每个元素，页面里都必须有 ----

// 2026-11 的导航改版删掉了三块表单/容器而脚本还在（上传来源白名单、外发通道规则、生效策略表），
// Python 测试全绿，到浏览器里才发现没有任何页面能设置允许上传的网段。这里按 id 全量比对，同类问题直接报错。
// 允许名单只收“脚本自带空值保护、页面可以没有”的元素，新增条目请在后面写明原因。
(() => {
  const html = fs.readFileSync(`${__dirname}/../src/sfss/web/index.html`, 'utf8');
  const defined=new Set([...html.matchAll(/\bid="([^"]+)"/g)].map(m=>m[1]));
  const referenced=new Set([...code.matchAll(/\$\("#([A-Za-z0-9_-]+)"\)/g)].map(m=>m[1]));
  for(const m of code.matchAll(/getElementById\("([^"]+)"\)/g)) referenced.add(m[1]);
  const optional=new Map([
    ['pending-approvals-badge', '待审批徽标：脚本先判断元素存在再更新'],
    ['service-identity-form', '遗留：服务身份改由「用户管理」抽屉创建，处理器用 ?. 绑定，没有对应表单'],
    ['service-identity-user', '同上'],
  ]);
  const missing=[...referenced].filter(id=>!defined.has(id)).sort();
  assert.deepEqual(missing, [...optional.keys()].sort(), 'app.js looks up elements that index.html does not define');
  console.log('Structure guard: every element the script looks up exists in the page OK');
})();

// ---- 门户标记守卫：页面带着门户标记，脚本先从标记读取门户 ----
// 带网关时每个门户在自己域名加端口的根路径上出页面，门户由核心写进 <meta name="sfss-portal">（来自可信网关的
// 区域身份）；标记为空表示不经网关的部署，脚本才按路径判断。标记或读取少了一样，页面就会把自己当成开发控制台。
(() => {
  const html = fs.readFileSync(`${__dirname}/../src/sfss/web/index.html`, 'utf8');
  const markers=[...html.matchAll(/<meta name="sfss-portal" content="([^"]*)">/g)];
  assert.equal(markers.length, 1, 'index.html must carry exactly one portal marker');
  assert.equal(markers[0][1], '', 'the marker in the page file is the empty placeholder the core fills in');
  const read = code.match(/const portal = \$\("meta\[name='sfss-portal'\]"\)\?\.content \|\| location\.pathname\.split\("\/"\)\[1\] \|\| "combined";/);
  assert.ok(read, 'app.js must take the portal from the marker first and fall back to the path');
  // 这一行的两种来源各执行一次：有标记取标记，标记为空（或页面没有标记）按路径。
  const line = read[0];
  const portalOf = (content, pathname) => new Function('document', 'location',
    'const $ = selector => document.querySelector(selector);\n' + line + '; return portal;')(
    {querySelector: () => (content === null ? null : {content})}, {pathname});
  assert.deepEqual([portalOf('admin', '/'), portalOf('', '/green'), portalOf(null, '/'), portalOf('', '/')],
                   ['admin', 'green', 'combined', 'combined']);
  console.log('Portal marker: the page carries the marker and the script takes the portal from it first OK');
})();
