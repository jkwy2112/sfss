"""控制台显示文字的唯一来源。

前端不再自带这些词汇，全部从 /v1/me 的 labels 字段读取。这里只有固定词汇（状态、能力、动作、页面名称）；
可配置的值不在此列，例如区域的显示名可在管理台修改并存入数据库（zone_display_names），接口返回的是改过的名字。
"""
from __future__ import annotations

from typing import Dict


# 区域显示名：默认值。管理台里改过的名字存数据库（zone_display_names），接口返回的是改过的名字
ZONES: Dict[str, str] = {
    'green': '绿区',
    'red': '红区',
    'admin': '管理区',
    'development': '开发控制台',
}

# 区域与角色的传输能力
CAPABILITIES: Dict[str, str] = {
    'inbound_upload': '文件传入上传',
    'inbound_download': '传入文件下载',
    'outbound_upload': '文件外发上传',
    'outbound_download': '已批准外发下载',
}

# 区域类型
KINDS: Dict[str, str] = {
    'data': '数据区',
    'management': '管理区',
}

# 区域定义的来源
ZONE_SOURCES: Dict[str, str] = {
    'deployment': '部署清单',
    'database': '数据库托管',
}

# 区域健康状态
ZONE_HEALTH: Dict[str, str] = {
    'healthy': '在线',
    'stale': '心跳超时',
    'unknown': '未检测',
    'not_applicable': '不适用',
}

# 入站文件状态
OBJECT_STATES: Dict[str, str] = {
    'pending_scan': '待扫描',
    'scanning': '扫描中',
    'quarantined': '已隔离',
    'released': '已放行',
    'rejected': '已拒绝',
    'expired': '已过期',
}

# 外发状态
OUTBOUND_STATES: Dict[str, str] = {
    'pending_scan': '待扫描',
    'scanning': '扫描中',
    'quarantined': '已隔离',
    'classified': '已分类',
    'pending_approval': '待审批',
    'approved': '已批准',
    'approval_rejected': '审批拒绝',
    'released_to_green': '已放行至绿区',
    'expired': '已过期',
}

# 审计动作
AUDIT_ACTIONS: Dict[str, str] = {
    'object.upload': '上传文件',
    'object.list': '查看对象列表',
    'object.download': '下载文件',
    'object.read_metadata': '查看元数据',
    'object.state_changed': '状态变化',
    'outbound.list': '查看外发列表',
    'outbound.upload': '外发上传',
    'outbound.approval.decision': '外发审批',
    'scan.complete': '扫描完成',
    'scan.error': '扫描错误',
    'session.login': '用户登录',
    'session.logout': '用户退出',
    'session.records_purged': '清理失效会话记录',
    'service_token.expired': '服务令牌自动过期',
    'audit.list': '查看审计',
    'admin.overview': '管理总览',
    'admin.config.read': '查看系统配置',
    'admin.session.list': '查看活动会话',
    'admin.session.revoke_user': '撤销用户会话',
    'admin.session.revoke_all': '紧急撤销全部会话',
    'admin.service_identity.create': '创建服务身份',
    'admin.service_token.list': '查看服务令牌',
    'admin.service_token.create': '签发服务令牌',
    'admin.service_token.revoke': '撤销服务令牌',
    'admin.user.create': '创建账号',
    'admin.user.update': '更新账号',
    'admin.user.approver': '变更审批员',
    'outbound.policy.update': '更新外发策略',
    'platform.network_policy.update': '修改上传来源白名单',
    # 主机上的发布包变更（原地升级及其回退），由部署工具写入
    'platform.release.upgraded': '升级发布包（原地升级）',
    'platform.release.rolled_back': '回退发布包（原地升级未通过验证）',
    'request.denied': '请求拒绝',
    'upload.session.create': '创建分片上传',
    'upload.session.read': '查看上传会话',
    'upload.part.complete': '完成上传分片',
    'upload.session.complete': '完成分片上传',
    'upload.session.cancel': '取消分片上传',
    'scan.cancelled': '停止扫描',
    'admin.channel_policy.create': '登记通道规则',
    'admin.channel_policy.delete': '删除通道规则',
    'admin.channel_policy.update': '修改通道规则',
    'admin.clamav.update': '更新病毒库',
    'admin.clamav.upload': '上传病毒库',
    'admin.config.update': '修改传输配置',
    'admin.content_types.update': '修改内容类型白名单',
    'admin.local_password_revoked': '撤销本地口令',
    'admin.role.create': '创建角色',
    'admin.role.delete': '删除角色',
    'admin.role.update': '修改角色',
    'admin.service_identity.update': '修改服务身份',
    'admin.storage_config.update': '修改存储配置',
    'admin.storage_alert.update': '修改存储空间提醒阈值',
    'storage.alert_raised': '存储空间占用达到提醒阈值',
    'storage.alert_reminded': '存储空间占用仍高于提醒阈值（再次提醒）',
    'storage.alert_cleared': '存储空间占用回落到提醒阈值以下',
    # 这些动作一直在写，只是没有名称，审计日志的“动作”一栏显示的是英文键名（2026-12-21 补齐）
    'admin.access_policy.updated': '修改网络访问白名单（主机命令）',
    'admin.access_policy.initialized': '记录网络访问白名单的初始值（全新部署）',
    'admin.initialized': '设置应急管理员口令（主机命令）',
    'admin.clamav.read': '查看病毒库更新日志',
    'admin.sensitive_keywords.updated': '修改敏感内容关键词',      # 接口写的是这个键名（与上面的 .update 只差一个字母）
    'ldap_sync.retired': 'LDAP 目录同步功能退役（结构迁移）',
    'object.payload_purged': '清除过期文件的正文',
    'outbound.payload_purged': '清除过期外发文件的正文',
    'outbound.scan.complete': '外发扫描完成',
    'outbound.scan.duplicate_ignored': '重复的外发扫描已忽略',
    'outbound.scan.error': '外发扫描出错',
    'payload.archived': '过期文件转入归档',
    'scan.duplicate_ignored': '重复的扫描已忽略',
    # 主机上的封存指纹与核心的启动、停止（2026-12-21 起；此前只有屏幕输出，管理台里查不到）
    'platform.configuration.resealed': '重新封存配置指纹（主机命令）',
    'platform.started': '服务启动',
    'platform.stopped': '服务停止',
    'audit.export': '导出审计日志',
    'admin.user.delete': '删除账号',
    'admin.user.role': '修改账号角色',
    'admin.sso_binding.reset': '重置单点登录身份绑定',
    'admin.wecom_workflow.create': '创建企微工作流',
    'admin.wecom_workflow.delete': '删除企微工作流',
    'admin.wecom_workflow.update': '修改企微工作流',
    'admin.zone.create': '创建托管区域',
    'admin.zone.delete': '删除托管区域',
    'admin.zone.update': '修改托管区域',
    'admin.zone.rename': '修改区域显示名',
    'admin.zone_container.create': '注册隔离容器',
    'admin.zone_container.delete': '删除隔离容器',
    'admin.zone_container.update': '修改隔离容器',
    'object.registered': '登记文件对象',
    'outbound.approval.callback': '收到企业审批结果',
    'outbound.download': '下载外发文件',
    'outbound.policy.read': '查看外发策略',
    'outbound.preview': '预览外发文件',
    'outbound.read_metadata': '查看外发元数据',
    'outbound.registered': '登记外发文件',
    'outbound.state_changed': '外发状态变化',
    'platform.access_policy.read': '查看访问白名单',
    'platform.effective_policy.read': '查看实际生效的策略',
    'platform.network_policy.read': '查看上传来源白名单',
    'request.authenticate': '请求认证',
    'request.error': '请求处理出错',
    'request.timeout': '请求超时',
    'session.backend_mismatch_revoked': '撤销其它登录方式的会话',
    'session.unbound_revoked': '撤销未绑定区域的会话',
    'upload.session.cancelled': '取消上传会话',
    'upload.session.completed': '完成上传会话',
    'upload.session.completion_reset': '重置上传会话',
    'upload.session.expired': '上传会话过期',
    'approval.started': '发起外发审批',
    'approval.decision': '外发审批决定',
    'approval.pending.list': '查看待我审批',
    'approval.pending.evidence': '查看审批证据（文件类型与结构）',
    'approval.connector.decision': '收到审批连接器的决定',
    'approval.im.binding_created': '生成 IM 账号绑定码',
    'approval.im.bind': '绑定 IM 账号',
    'admin.approval_workflow.read': '查看审批流程',
    'admin.approval_workflow.update': '修改审批流程',
    'admin.sensitive_keywords.read': '查看敏感内容关键词',
    'admin.sensitive_keywords.update': '修改敏感内容关键词',
    'admin.approval_requests.read': '查看审批申请',
}

# 部署模式
DEPLOYMENT_MODES: Dict[str, str] = {
    'inbound': '绿区上传→红区下载',
    'outbound': '红区上传→外发审批',
    'bidirectional': '单核心双向（传入+外发）',
    'combined': '全功能开发模式',
}

# 传输方向
DIRECTIONS: Dict[str, str] = {
    'inbound': '传入',
    'outbound': '外发',
}

# 扫描器简称
SCANNERS: Dict[str, str] = {
    'clamav': 'ClamAV',
    'yara': 'YARA',
    'mock': 'Mock',
}

# 扫描器与检查环节（详情）
SCANNER_DETAILS: Dict[str, str] = {
    'clamav': 'ClamAV 病毒扫描',
    'mock': '开发模拟扫描器',
    'yara': 'YARA 规则',
    'builtin-semiconductor': '内容分类器',
    'integrity': '完整性校验',
    'post-scan-integrity': '扫描后完整性',
    'pipeline': '扫描管线',
    'runtime-policy': '运行时策略',
    'classifier': '内容分类',
    'type-policy': '文件类型策略',
    'classification-policy': '分类策略',
    'maintenance': '扫描时限',
    'startup': '服务重启',
}

# 控制台页面
PAGES: Dict[str, str] = {
    'dashboard': '仪表盘',
    'transfer-upload': '上传文件',
    'transfer-submit': '提交外发',
    'transfer-download': '已放行文件',
    'zones': '区域总览',
    'zone-mgmt': '区域管理',
    'policy-mgmt': '通道策略',
    'wecom-mgmt': '企微工作流',
    'governance-objects': '对象管控',
    'governance-sessions': '活动会话',
    'governance-audit': '审计日志',
    'governance-scanners': '扫描器',
    'system-config': '传输配置',
    'user-mgmt': '用户管理',
    'role-mgmt': '角色管理',
    'system-tokens': '服务令牌',
    'storage-mgmt': '存储管理',
    'approval-flow': '审批流程',
    'approvals': '待我审批',
}

# 审批：提供者与申请状态
APPROVAL_PROVIDERS: Dict[str, str] = {'local': '本地审批', 'wecom': '企业微信', 'workflow': '审批流程（平台内逐级审批）'}
APPROVAL_STATES: Dict[str, str] = {'pending': '审批中', 'approved': '已通过', 'rejected': '已驳回', 'expired': '已过期'}
# 审批人在某一级做出的决定
APPROVAL_DECISIONS: Dict[str, str] = {'approved': '批准', 'rejected': '拒绝'}
# 通知类型（站内待办与邮件共用）
APPROVAL_NOTICES: Dict[str, str] = {'pending': '待审批通知', 'reminder': '超时提醒', 'next_level': '进入下一级通知',
                                    'approved': '已批准通知', 'rejected': '已驳回通知', 'expired': '已过期通知'}
# 一封通知的投递状态：等待重试，或已停止重试（超过次数、没有邮箱地址、邮件未启用）
APPROVAL_DELIVERY: Dict[str, str] = {'retrying': '等待重试', 'stopped': '已停止重试'}
# 病毒扫描开关：只有部署明确允许时管理台才能关闭。页面上不显示“病毒扫描已关闭”的提示（2026-12-10 明确决定去掉）；
# 管理台「扫描器」页只用一句话说明病毒库更新为什么不可用。
VIRUS_SCANNING: Dict[str, str] = {
    'option': '关闭病毒扫描（只运行 YARA 规则）',
    'option_hint': '本部署允许在管理台关闭病毒扫描。关闭后上传的文件不经 ClamAV 查杀即放行；保存后需停机重新封存才生效。',
    'scanner_status': '病毒扫描已关闭，病毒库更新不可用。',
}
# 邮件服务器的加密方式
SMTP_SECURITY: Dict[str, str] = {'starttls': 'STARTTLS（587 等端口）', 'ssl': 'SSL/TLS（465 等端口）'}
# 管理台「传输配置」里“访问来源”卡片各行的名称（记录保存在数据库里，网页只读；见 access_policy.py）。
# “导向”是统一入口把访客送到哪个门户；“允许打开”是哪些来源能打开门户本身，两者是两回事。
ACCESS_POLICY: Dict[str, str] = {
    'management': '管理台，以及统一入口的 /admin',
    'landing_green': '统一入口首页 · 导向绿区门户',
    'landing_red': '统一入口首页 · 导向红区门户',
    'green_portal': '绿区门户 · 允许打开的来源',
    'red_portal': '红区门户 · 允许打开的来源',
    'unrestricted': '不限制（网络能通就能打开，再登录）',
}
NOTIFY_CHANNELS: Dict[str, str] = {'': '自动（优先企业微信 → 飞书 → 邮件）', 'wecom': '企业微信', 'feishu': '飞书', 'email': '邮件'}
# 内置内容类型的名称：审批通知与待办里的“文件类型”用它（结构摘要见 structure.py）
FILE_TYPES: Dict[str, str] = {'application/pdf': 'PDF 文档', 'application/zip': 'ZIP 压缩包',
                              'application/gzip': 'gzip 压缩文件', 'image/png': 'PNG 图像', 'image/jpeg': 'JPEG 图像',
                              'application/x-elf': 'ELF 目标或可执行文件', 'text/plain': '纯文本',
                              'application/octet-stream': '未知二进制'}


# 审计记录里的结果与位置（“区域”一列除区域外还会出现隔离区、维护任务、启动过程等）
AUDIT_OUTCOMES: Dict[str, str] = {
    'success': '成功', 'denied': '已拒绝', 'redirect': '跳转', 'accepted': '已受理', 'approved': '批准', 'rejected': '拒绝',
    'quarantined': '已隔离', 'released': '已放行', 'expired': '已过期', 'ignored': '已忽略', 'processed': '已处理',
    'error': '出错', 'failure': '失败', 'blocked': '已拦截',
}
AUDIT_PLACES: Dict[str, str] = {'isolation': '隔离区', 'maintenance': '维护任务', 'startup': '启动过程', 'shutdown': '停止过程', 'local': '本机操作', 'unknown': '未知'}
# 状态的展示顺序（按生命周期）。接口的 JSON 按键名排序输出，顺序只能靠这种列表下发。
OBJECT_STATE_ORDER = ['pending_scan', 'scanning', 'quarantined', 'released', 'rejected', 'expired']
OUTBOUND_STATE_ORDER = ['pending_scan', 'scanning', 'quarantined', 'classified', 'pending_approval', 'approved',
                        'approval_rejected', 'released_to_green', 'expired']


# 各门户登录页的标题。没有专门写法的区域按“SFSS <显示名>文件门户”拼。
PORTAL_TITLES: Dict[str, Dict[str, str]] = {"admin": {"brand": "SFSS 管理员后台", "login": "登录管理员后台"}}
DATA_PORTAL_BRAND = "SFSS {name}文件门户"
DATA_PORTAL_LOGIN = "登录{name}文件门户"


# 运行时配置不在“已接受”状态时管理台顶部的提示（/v1/me 的 configuration_state，只有平台管理员拿到）。
# 这期间数据面的请求被拒绝（503），管理台的查看和回滚通道仍然可用。前两类原因靠停服 → 重新封存 → 启动解决。
CONFIGURATION_STATE: Dict[str, Dict[str, str]] = {
    'title': '配置已修改，尚未生效',
    'impact': '在生效之前，上传、下载等传输操作都会被拒绝；管理台的查看和修改不受影响。',
    'fingerprint': '封存配置改过了（传输配置、内容类型白名单、扫描器组合、存储后端都属于这一类），还没有停服重新封存。',
    'scanner_policy': '病毒扫描的文件数上限改过了，还没有应用到扫描器。',
    'secret': '运行时秘密文件的校验没有通过。',
    'artifact': '受信的运行时文件发生了变化。',
    'fix_by_reseal': '请在服务器上依次执行下面三步（约 1 分钟中断）；启动时的预检通过后，配置才生效：',
    'fix_by_operator': '这类问题不是重新封存能解决的：请把上面的原因交给主机运维排查，排除之前系统会保持这个状态。',
    'changes': '本次启动以来的配置修改',
    'no_change_record': '本次启动以来没有管理台的修改记录：请核对主机上的操作，或查看审计日志。',
    'commands': ['./stack.sh --env <应答文件> stop', './manage.sh --env <应答文件> fingerprint', './stack.sh --env <应答文件> start'],
    'user_message': '系统配置正在更新，暂时无法传输，请稍后再试；持续出现时请联系管理员。',
}


def vocabulary() -> Dict[str, dict]:
    """下发给前端的全部显示文字。"""
    return {
        "zones": ZONES, "capabilities": CAPABILITIES, "kinds": KINDS, "zone_sources": ZONE_SOURCES, "zone_health": ZONE_HEALTH, "object_states": OBJECT_STATES, "outbound_states": OUTBOUND_STATES, "audit_actions": AUDIT_ACTIONS, "deployment_modes": DEPLOYMENT_MODES, "directions": DIRECTIONS, "scanners": SCANNERS, "scanner_details": SCANNER_DETAILS, "pages": PAGES, "approval_providers": APPROVAL_PROVIDERS, "approval_states": APPROVAL_STATES, "audit_outcomes": AUDIT_OUTCOMES, "audit_places": AUDIT_PLACES,
        "object_state_order": OBJECT_STATE_ORDER, "outbound_state_order": OUTBOUND_STATE_ORDER,
        "approval_providers": APPROVAL_PROVIDERS, "approval_states": APPROVAL_STATES,
        "approval_decisions": APPROVAL_DECISIONS, "approval_notices": APPROVAL_NOTICES,
        "approval_delivery": APPROVAL_DELIVERY, "smtp_security": SMTP_SECURITY,
        "file_types": FILE_TYPES, "notify_channels": NOTIFY_CHANNELS,
        "virus_scanning": VIRUS_SCANNING,
        "access_policy": ACCESS_POLICY,
        "configuration_state": CONFIGURATION_STATE,
        "portal_titles": {**PORTAL_TITLES, **{
            zone_id: {"brand": DATA_PORTAL_BRAND.format(name=name), "login": DATA_PORTAL_LOGIN.format(name=name)}
            for zone_id, name in ZONES.items() if zone_id not in PORTAL_TITLES and zone_id != "development"}},
    }


def portal_titles(zones) -> Dict[str, Dict[str, str]]:
    """各门户登录页的标题，按区域当前的显示名生成（管理区固定，数据区按“文件门户”拼）。"""
    result = {}
    for zone in zones:
        name = zone["display_name"]
        if zone["kind"] == "management":
            result[zone["id"]] = dict(PORTAL_TITLES.get(zone["id"], {"brand": "SFSS 管理员后台", "login": "登录管理员后台"}))
        else:
            result[zone["id"]] = {"brand": DATA_PORTAL_BRAND.format(name=name), "login": DATA_PORTAL_LOGIN.format(name=name)}
    return result
