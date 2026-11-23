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
