#!/usr/bin/env python3
"""SFSS V1 生产部署总入口（入站或出站，由应答文件里的 SFSS_DEPLOYMENT_MODE 决定，缺省为入站）：从裸机到部署完成，每个阶段一条命令。

    stack.sh --env <answers.env> <command> [options]

按顺序执行：
  check-host        只读体检：应答文件、操作系统、Docker、目录、端口、DNS、部署输入
  bootstrap         安装 Docker Engine 与 Compose，创建部署目录（幂等）
  certs request     为 AD CS 签发的证书生成私钥和 CSR，并产出提交用的 Windows 批处理
  certs import      校验取回的证书并安装到 TLS 输入目录
  pki init          生成内部 mTLS 证书（蓝区入口 + 三个区域网关）
  deploy            锁定镜像 → prepare → build → initialize → 预检 → 启动 → 验证
  verify            部署后验证：容器、证书链、就绪、身份源对接、统一入口、路由隔离

运行维护：
  status | start | stop | backup | export-audit | restore-drill
  renew             更换一张企业 CA 签发的证书（门户 / 统一入口）
  pki rotate        轮换内部 mTLS 证书
  admin-password    设置或重置本地应急管理员 admin 的口令（只能在主机上执行，交互式输入）
  smtp-password     设置或更换审批邮件的 SMTP 口令（只能在主机上执行，交互式输入两遍；写入私有文件，不用重启）
  revoke-local-password  撤销一个账号的本地口令（--username；此后只能经企业 SSO 登录）
  access-policy     显示数据库里记录的网络访问白名单（管理台与统一入口的来源网段；网页只读）
  set-access-policy 修改网络访问白名单（只能以 root 在本机执行；写入数据库、重新渲染并重启）

设计约束：本部署不运行身份服务——登录对接独立部署的 Keycloak（标准 OIDC）；证书私钥在本机
生成、不出主机；口令与客户端密钥只从私有文件读取；任何校验失败都停止并保留现场。
本入口复用同目录 manage.py 的全部受审操作，不绕过它的生产门禁。
"""
import argparse
import getpass
import importlib.util
import ipaddress
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unicodedata
from pathlib import Path
from urllib.parse import urlencode, urlparse

HERE = Path(__file__).resolve().parent


def _shared(name, path):
    """同一进程内只加载一次：两个部署包与测试用的是同一份函数和异常类对象。"""
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, path)
        sys.modules[name] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sys.modules[name])
    return sys.modules[name]

MANAGE = _shared("sfss_manage", HERE / "manage.py")
COMMON = _shared("sfss_deploy_common", HERE.parent / "deploy_common.py")
DeployError, log, step, require, sh, explained = (COMMON.DeployError, COMMON.log, COMMON.step, COMMON.require, COMMON.sh,
                                                   COMMON.explained)

PUBLIC_ROLES = ("green", "red", "admin", "landing")       # 企业 CA 签发、由浏览器访问的证书
ZONE_ROLES = ("green", "red", "admin")
GATEWAY_COMMON_NAMES = {zone: f"sfss-{zone}-gateway" for zone in ZONE_ROLES}
# 网络访问白名单的三个名单：命令行上整体替换用的选项名、数据库里的字段、显示时的名称。增量修改的选项是
# --add-<选项名> / --remove-<选项名>。放在模块级：命令行注册选项时不依赖 Stack 类（测试会把它换成假对象）。
ACCESS_LISTS = {"management": ("management-cidrs", "management_source_cidrs", "管理台，以及统一入口的 /admin"),
                "landing_green": ("landing-green-cidrs", "landing_green_cidrs", "统一入口首页导向绿区门户"),
                "landing_red": ("landing-red-cidrs", "landing_red_cidrs", "统一入口首页导向红区门户"),
                # 门户自己的访问来源：与上面两个“导向”名单是两回事——导向名单只决定统一入口把访客跳到哪里，
                # 这两个名单决定哪些来源能打开门户本身（空 = 不限制）。
                "green_portal": ("green-portal-cidrs", "green_portal_cidrs", "绿区门户允许访问的来源（空 = 不限制）"),
                "red_portal": ("red-portal-cidrs", "red_portal_cidrs", "红区门户允许访问的来源（空 = 不限制）")}
# set-access-policy 的帮助（2026-12-21）：此前的帮助是 16 个英文长选项——用法一栏占十几行、每个选项一句英文长话、
# 没有示例，运维在服务器上看不全。分组标题和选项名都从 ACCESS_LISTS 生成，不会和实现走散。
ACCESS_POLICY_USAGE = "%(prog)s [--yes] [名单选项 …]"
ACCESS_POLICY_INTRO = (
    "修改网络访问白名单（只能以 root 在本机执行；网页上只读）。\n"
    "写入数据库 → 重新渲染网关与核心配置 → 重新封存 → 启动，服务中断约 1 到 2 分钟。\n"
    "所有校验都在停服之前做：写错的值、要减的网段不在名单里、两个导向名单重叠、\n"
    "管理台名单变空——都直接报错、保持现状。\n"
    "网段写成 IP 或 CIDR（单个地址写 x.x.x.x/32），多个用逗号分隔。\n"
    "按客户端的真实地址判断：中间有代理或地址转换时，填转换后的地址。\n"
    "日常用“加网段 / 减网段”：没提到的名单和网段保持不变，不容易因为漏写把谁踢出去。")
ACCESS_POLICY_EXAMPLES = r'''示例（$S 代表 "./stack.sh --env <应答文件>"，在发布包的工具目录里执行）：

  S="./stack.sh --env <应答文件>"

  # 先看现在的五个名单
  $S access-policy

  # 管理台：加一个地址
  $S set-access-policy --add-management-cidrs 10.13.13.156/32

  # 红区导向：去掉一个网段、加一个网段（其它名单不动）
  $S set-access-policy --remove-landing-red-cidrs 10.11.15.0/24 \
                       --add-landing-red-cidrs 10.13.15.0/24

  # 让一个网段能打开绿区门户：导向名单和门户名单一起加（这两个名单通常填一样）
  $S set-access-policy --add-landing-green-cidrs 10.11.16.0/24 \
                       --add-green-portal-cidrs 10.11.16.0/24

  # 红区门户：整体替换成这三个网段（必须写全）
  $S set-access-policy --red-portal-cidrs \
                       10.13.24.0/24,10.11.24.0/24,10.20.24.0/24

  # 取消绿区门户的来源限制（空 = 不限制）
  $S set-access-policy --green-portal-cidrs ""

  # 用一条 ssh 命令远程执行（没有交互终端）时加 --yes
  $S set-access-policy --yes --add-management-cidrs 10.13.13.156/32
'''
ACCESS_POLICY_REPLACE_HELP = {
    "management": "整体替换：新的完整名单（不能为空）",
    "landing_green": "整体替换：新名单（与红区导向不能重叠）",
    "landing_red": "整体替换：新名单（与绿区导向不能重叠）",
    "green_portal": '整体替换：新的完整名单；"" = 不限制',
    "red_portal": '整体替换：新的完整名单；"" = 不限制',
}
# access：同一条命令的短写法（2026-12-24，运维提出“一行看不全，认不出哪个是操作、哪个是名单、哪个是网段”）。
# set-access-policy 把动词和名单名粘在一个长选项里（--remove-landing-red-cidrs）：五个名单乘三种操作是 15 个选项，
# 一行放不下。短写法里动词在前、名单居中、网段在后，都是位置参数：
#   access show [名单 …]
#   access add admin 10.13.13.156
#   access remove landing-red 10.11.15.0/24
#   access set portal-red 10.13.24.0/24 10.11.24.0/24 10.20.24.0/24      整体替换，必须写全
#   access set portal-green ""                                            空名单 = 不限制
# 几段修改写在同一条命令里，服务只重启一次；名单用 + 连起来，是把同一些网段加到（或减自）每一个名单：
#   access add landing-green+portal-green 10.11.16.0/24
# 两套写法落到同一段代码（Stack.set_access_policy）；长选项写法留给已有的脚本。
ACCESS_VERBS = ("show", "add", "remove", "set")
# 短名 → ACCESS_LISTS 的键。两对名单的叫法对称：landing-* 是统一入口把访客导向哪个门户，portal-* 是谁能打开门户。
ACCESS_NAMES = {"admin": "management", "landing-green": "landing_green", "landing-red": "landing_red",
                "portal-green": "green_portal", "portal-red": "red_portal"}
ACCESS_USAGE = "%(prog)s show [名单 …]\n      %(prog)s 操作 名单 网段 [网段 …] [操作 名单 网段 …] [--yes]"
ACCESS_INTRO = (
    "查看和修改访问来源（五个名单）：谁能打开管理台、统一入口把访客导向哪个门户、\n"
    "谁能打开绿区 / 红区门户。\n"
    "只能以 root 在本机执行；网页上只读。修改会停服重启（约 1 到 2 分钟）。\n"
    "所有校验都在停服之前做：写错的值、要减的网段不在名单里、\n"
    "两个导向名单重叠、管理台名单变空，都直接报错、保持现状。\n"
    "\n"
    "操作： show 查看 | add 加网段 | remove 减网段 | set 整体替换\n"
    "       set 给出的网段就是这个名单的全部内容\n"
    "名单： admin          管理台，以及统一入口的 /admin（不能为空）\n"
    "       landing-green 统一入口首页导向绿区门户（不能与 landing-red 重叠）\n"
    "       landing-red   统一入口首页导向红区门户\n"
    '       portal-green  绿区门户允许访问的来源；set portal-green "" 表示不限制\n'
    '       portal-red    红区门户允许访问的来源；set portal-red "" 表示不限制\n'
    "网段写成 IP 或 CIDR（单个地址直接写 IP），多个用空格隔开；\n"
    "按客户端的真实地址判断，中间有代理或地址转换时填转换后的地址。")
ACCESS_EXAMPLES = r'''示例（$S 代表 "./stack.sh --env <应答文件>"，在发布包的工具目录里执行）：

  S="./stack.sh --env <应答文件>"

  # 查看五个名单
  $S access show

  # 管理台加一个地址
  $S access add admin 10.13.13.156

  # 红区导向去掉一个网段
  $S access remove landing-red 10.11.15.0/24

  # 红区门户：整体替换成这三个网段
  $S access set portal-red 10.13.24.0/24 10.11.24.0/24 10.20.24.0/24

  # 取消绿区门户的来源限制
  $S access set portal-green ""

  # 一个网段既能被导向、又能打开绿区门户（两个名单一起加）
  $S access add landing-green+portal-green 10.11.16.0/24

  # 红区导向一减一加；其它名单不动，服务只重启一次
  $S access remove landing-red 10.11.15.0/24 \
          add landing-red 10.13.15.0/24

  # 用一条 ssh 命令远程执行（没有交互终端）时加 --yes
  $S access add admin 10.13.13.156 --yes
'''


def display_width(text):
    """终端里的显示宽度：汉字（和全角标点）占两列。"""
    return sum(2 if unicodedata.east_asian_width(character) in "WF" else 1 for character in text)


TERMINAL_WIDTH = 78                      # 80 列的终端里留两列
LOG_PREFIX = "[deploy] "                  # deploy_common.log() 给每行加的前缀，占 9 列


def fold_list(head, items, width=TERMINAL_WIDTH - len(LOG_PREFIX)):
    """“抬头：a, b, c” 折在 width 个终端列以内：只在逗号后折，网段不会被拆开，续行与第一项对齐。

    折好的行交给 log() 打印，所以默认宽度已经扣掉它加的 [deploy] 前缀。绿区的名单有七八个网段，写成一行在
    80 列的终端里会被硬折成三行，看不出哪里是名单、哪里是网段。
    """
    lines, line, used = [], head, display_width(head)
    for position, item in enumerate(items):
        piece = item if position == 0 else ", " + item
        if position and used + display_width(piece) > width:
            lines.append(line)
            line, used, piece = " " * display_width(head), display_width(head), item
        line, used = line + piece, used + display_width(piece)
    lines.append(line)
    return lines


BREAK_AFTER = "，、；：）＂” "        # 只在这些标点或空格之后折，标点留在行尾


def fold_text(text, width=TERMINAL_WIDTH - len(LOG_PREFIX)):
    """一句说明折在 width 个终端列以内（交给 log() 打印，前缀已经扣掉）：只在标点或空格之后折；
    整句都没有可折的位置时才硬折。"""
    lines = []
    indent = text[:len(text) - len(text.lstrip())]       # 续行保留开头的缩进
    while display_width(text) > width:
        cuts = [index + 1 for index, character in enumerate(text)
                if character in BREAK_AFTER and display_width(text[:index + 1]) <= width]
        if cuts:
            cut = cuts[-1]
        else:                                   # 没有标点：按字符累计到宽度
            cut, used = 0, 0
            while cut < len(text) and used + display_width(text[cut]) <= width:
                used += display_width(text[cut]); cut += 1
        lines.append(text[:cut].rstrip())
        text = indent + text[cut:].lstrip()
    lines.append(text)
    return lines


def plain_label(label):
    """名单在输出里的名字：去掉“（空 = 不限制）”——名单为空时直接显示“不限制”，不用每个标签都带着这句话。"""
    return label.replace("（空 = 不限制）", "")


def log_folded(text):
    """一句可能超过终端宽度的说明：折行后逐行打印。"""
    for line in fold_text(text):
        log(line)


def access_lists(token):
    """名单那一段：admin，或 landing-green+portal-green；写错了把可用的名字列出来。"""
    names = token.split("+")
    if not all(names) or any(name not in ACCESS_NAMES for name in names):
        raise COMMON.DeployError(f"没有这样的名单：{token!r}。可用的名单：{', '.join(ACCESS_NAMES)}"
                                 "（写法和示例见 access --help）")
    wanted = {ACCESS_NAMES[name] for name in names}
    return [name for name in ACCESS_LISTS if name in wanted]      # 按 ACCESS_LISTS 的顺序，重复写的只算一次


def parse_access(words):
    """access 命令的位置参数 → [(操作, [名单 …], [网段 …]), …]；查看是 ("show", [名单 …], [])。

    动词是保留字，网段不会与它同名，所以“操作 名单 网段 … 操作 名单 网段 …”不用分隔符就读得开。
    网段之间用空格或逗号隔开都可以；"" 表示空名单（只有 set 可以）。
    """
    if not words or words[0] not in ACCESS_VERBS:
        raise COMMON.DeployError("access 后面先写操作（show / add / remove / set），再写名单和网段；写法和示例见 access --help")
    if words[0] == "show":
        if any(word in ACCESS_VERBS for word in words[1:]):
            raise COMMON.DeployError("show 只用来看，不能和修改写在同一条命令里；修改另起一条 access add / remove / set")
        return [("show", [name for token in words[1:] for name in access_lists(token)], [])]
    plan, position = [], 0
    while position < len(words):
        verb = words[position]
        if verb not in ACCESS_VERBS:
            raise COMMON.DeployError(f"{verb!r} 前面缺少操作（add / remove / set）")
        if position + 1 >= len(words) or words[position + 1] in ACCESS_VERBS:
            raise COMMON.DeployError(f"{verb} 后面要写名单（{', '.join(ACCESS_NAMES)}）")
        list_token = words[position + 1]
        lists = access_lists(list_token)
        position += 2
        networks, empty = [], False
        while position < len(words) and words[position] not in ACCESS_VERBS:
            token = words[position]
            if token == "":
                empty = True
            else:
                networks += [value for value in token.replace(",", " ").split() if value]
            position += 1
        if not networks and not empty:
            raise COMMON.DeployError(f"{verb} {list_token} 后面要写网段（IP 或 CIDR，多个用空格隔开）")
        if empty and (networks or verb != "set"):
            raise COMMON.DeployError('只有 set 可以把名单替换成空（写 ""）：管理台名单不能为空，add / remove 后面要写网段')
        plan.append((verb, lists, networks))
    return plan


class AccessPolicyHelpFormatter(argparse.RawDescriptionHelpFormatter):
    """选项名最长的是 --remove-landing-green-cidrs 网段（连缩进 35 列）：说明从第 36 列开始，才能和选项名排在同一行。
    80 列的终端里说明只剩 42 列（21 个汉字），每条说明都要短于这个数。"""

    def __init__(self, prog, indent_increment=2, max_help_position=36, width=None):
        super().__init__(prog, indent_increment, max_help_position, width)

BLUE_COMMON_NAME = "blue-in-sfss.internal"       # 入站部署的蓝区内部主机名；出站部署是 blue-out-sfss.internal（见 manage.direction_profile）
INTERNAL_FILES = {"blue": ("server.pem", "server-key.pem", "client-ca.pem", "client-ca.crl.pem"),
                  **{zone: ("client.pem", "client-key.pem", "blue-ca.pem", "blue-ca.crl.pem") for zone in ZONE_ROLES}}
SERVICES = ("core", "blue", "green", "red", "admin", "landing", "updater", "clamav")
# 内部 CA 的 CRL 有效期很长：CRL 一旦过期，网关与蓝区之间的 mTLS 会整体中断。
INTERNAL_DEFAULTS = {"ca_days": 3650, "leaf_days": 825, "crl_days": 3650}

# 一次性特权容器：以服务账号的属主和权限把新证书写入状态目录（先保留旧文件），核心容器不参与。
INSTALL_SCRIPT = """import json,os,shutil,stat,sys
from pathlib import Path
plan=json.loads(sys.argv[1])
tls=Path('/tls'); change=Path('/change')
for role,entries in plan.items():
 target=tls/role
 if not target.is_dir(): raise SystemExit('unknown TLS role directory: '+role)
 for name,mode in entries.items():
  staged=change/(role+'__'+name)
  if not stat.S_ISREG(staged.lstat().st_mode): raise SystemExit('staged file is missing: '+name)
  current=target/name
  if current.exists() or current.is_symlink():
   if not stat.S_ISREG(current.lstat().st_mode): raise SystemExit('TLS target must be a regular file')
   kept=change/'previous'/role/name
   kept.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
   if not kept.exists(): shutil.copy2(current,kept)
  fd=os.open(current,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o400)
  with os.fdopen(fd,'wb') as stream:
   stream.write(staged.read_bytes()); stream.flush()
   os.fchown(stream.fileno(),10001,10001); os.fchmod(stream.fileno(),mode); os.fsync(stream.fileno())
print('installed')
"""


def history_root(stack, name):
    path = stack.stack_dir / name
    path.mkdir(mode=0o700, exist_ok=True)
    path.chmod(0o700)
    return path


class Stack:
    def __init__(self, answers):
        self.answers = Path(answers).absolute()
        self.deployment = MANAGE.Deployment(self.answers)     # 复用管理器的全部应答校验与派生值
        self.values = self.deployment.values
        self.state, self.secrets = self.deployment.state, self.deployment.secrets
        self.config = self.deployment.config
        self.tls_input = Path(self.values["HOST_TLS_DIR"])
        self.stack_dir = Path(self.values.get("STACK_DIR", "") or "")
        require(self.stack_dir.is_absolute() and self.stack_dir == self.stack_dir.resolve(),
                "STACK_DIR must be an absolute canonical path (private keystore and enrollment workspace)")
        require(MANAGE.outside(self.stack_dir, MANAGE.REPO) and self.stack_dir != Path("/"),
                "STACK_DIR must be outside the source repository")
        for other in (self.state, self.secrets):
            require(MANAGE.outside(self.stack_dir, other) and MANAGE.outside(other, self.stack_dir),
                    "STACK_DIR must be a separate tree from the state and secrets directories")
        require(self.deployment.landing_enabled(),
                "the production stack requires the landing entry (LANDING_DOMAIN and LANDING_* values)")
        self.bind = self.values.get("BIND_ADDRESS", "127.0.0.1")
        self.ports = {role: int(self.values[role.upper() + "_PORT"]) for role in PUBLIC_ROLES}
        landing_hosts = {zone: urlparse(self.values[f"LANDING_{zone.upper()}_URL"]).hostname.lower() for zone in ZONE_ROLES}
        explicit = {zone: self.values.get(zone.upper() + "_HOSTNAME", "").strip().lower() for zone in ZONE_ROLES}
        for zone in ZONE_ROLES:
            require(not explicit[zone] or explicit[zone] == landing_hosts[zone],
                    f"{zone.upper()}_HOSTNAME must match the host of LANDING_{zone.upper()}_URL ({landing_hosts[zone]})")
        self.hostnames = {**{zone: explicit[zone] or landing_hosts[zone] for zone in ZONE_ROLES},
                          "landing": self.values["LANDING_DOMAIN"].strip().lower()}
        # 核心按浏览器访问的 Host 构造登录回调地址：每个门户的主机名都必须是某条已登记回调地址的主机名，
        # 否则身份源会拒绝登录。
        try:
            callback_hosts = {urlparse(uri.strip()).hostname for uri in
                              self.values.get("SFSS_SSO_REDIRECT_URIS", "").replace(" ", ",").split(",") if uri.strip()}
        except ValueError as exc:
            raise DeployError("SFSS_SSO_REDIRECT_URIS contains an invalid address") from exc
        for zone in ZONE_ROLES:
            require(self.hostnames[zone] in callback_hosts,
                    f"the {zone} portal hostname {self.hostnames[zone]} is not the host of any SFSS_SSO_REDIRECT_URIS entry")
        self.ca_file = Path(self.values["TRUSTED_CA_FILE"]).absolute() if self.values.get("TRUSTED_CA_FILE", "").strip() else None
        issuer_host = MANAGE._sso_issuer(self.values)[1]
        require(issuer_host not in set(self.hostnames.values()),
                "the identity provider hostname must differ from every portal and landing hostname")

    # ---- 基础设施 -------------------------------------------------------
    @property
    def keystore(self):
        return self.stack_dir / "keystore"

    @property
    def enrollment(self):
        return self.stack_dir / "enrollment"

    def ensure_workspace(self, *names):
        for path in (self.stack_dir, *(self.stack_dir / name for name in names)):
            path.mkdir(parents=True, exist_ok=True, mode=0o700)
            path.chmod(0o700)

    def manage(self, command, *arguments, output=False, data=None):
        # data：交给 manage.sh 标准输入的内容（目前只有 smtp-password 的口令）。
        result = sh(["bash", HERE / "manage.sh", "--env", self.answers, command, *arguments], check=False, data=data)
        if result.returncode:
            # manage.sh 把原因作为最后一行 JSON 写在标准输出上；compose 的进度行在标准错误上、恰好排在最后。
            # 原因永远放在最前，不让进度行把它挤掉。
            raise DeployError(f"manage.sh {command} failed:\n    " + "\n    ".join(explained(result)))
        if not output:
            return None
        lines = [line for line in result.stdout.decode().splitlines() if line.startswith("{")]
        require(lines, f"manage.sh {command} produced no JSON result")
        return json.loads(lines[-1])

    def compose_command(self, *arguments):
        return ["docker", "compose", "--env-file", self.config / "compose.env", "-p", self.values["COMPOSE_PROJECT_NAME"],
                "-f", HERE / "compose.yaml", *arguments]

    def containers(self):
        result = sh(self.compose_command("ps", "--all", "--format", "json"), check=False)
        if result.returncode or not result.stdout.strip():
            return {}
        text = result.stdout.decode()
        rows = json.loads(text) if text.strip().startswith("[") else [json.loads(line) for line in text.splitlines()]
        return {row["Service"]: row for row in rows}

    def expected_services(self):
        return list(SERVICES) + (["minio"] if self.values.get("SFSS_STORAGE_BACKEND") == "s3" else [])

    # ---- check-host ------------------------------------------------------
    def check_host(self):
        step("应答文件")
        log(f"answers parsed and validated: {self.answers}")
        print(f"     project={self.values['COMPOSE_PROJECT_NAME']} release={self.values['SFSS_RELEASE_ID']} "
              f"storage={self.values.get('SFSS_STORAGE_BACKEND', 'local')}")
        for role in PUBLIC_ROLES:
            print(f"     {role:<8} https://{self.hostnames[role]}:{self.ports[role]}")
        sso = self.deployment.sso_settings()
        print(f"     identity provider {sso['issuer']} (client {sso['client_id']}, independently deployed)")
        paths = [("state", self.state), ("secrets", self.secrets), ("TLS input", self.tls_input), ("stack", self.stack_dir)]
        ports = [(role, port) for role, port in self.ports.items()]
        issuer = urlparse(sso["issuer"])
        findings = COMMON.host_audit(self.values, paths, ports,
                                     [(role, self.hostnames[role]) for role in PUBLIC_ROLES] + [("identity provider", issuer.hostname)],
                                     self.bind, int(self.values.get("CHECK_MIN_FREE_BYTES", str(102 * 2**30))))
        step("部署输入")
        record = lambda level, message: findings.append((level, message)) or print(f"{level}: {message}", flush=True)
        rules = Path(self.values["SFSS_YARA_RULES"])
        record("PASS" if rules.is_file() else "FAIL", f"YARA rules {rules}")
        try:
            COMMON.private_file(self.values, "SFSS_SSO_CLIENT_SECRET_SOURCE", minimum=32, label="identity provider client secret")
            record("PASS", f"identity provider client secret file {self.values['SFSS_SSO_CLIENT_SECRET_SOURCE']} is private and valid")
        except DeployError as exc:
            record("FAIL", str(exc))
        if self.ca_file:
            try:
                record("PASS", f"enterprise CA bundle {self.ca_file}: {len(COMMON.read_certificates(self.ca_file))} certificate(s)")
            except (DeployError, OSError) as exc:
                record("FAIL", str(exc))
        else:
            record("WARN", "TRUSTED_CA_FILE is not set: the core will trust only public CAs")
        missing = [f"{role}/{name}" for role, names in self.deployment.tls_files().items() for name in names
                   if not (self.tls_input / role / name).is_file()]
        record("PASS" if not missing else "WARN",
               "all TLS input files are present" if not missing else
               "TLS input files not ready yet: " + ", ".join(missing) + " (certs import + pki init)")
        step("结果")
        require(not COMMON.report(findings), "check-host found blocking problems")
        log("check-host passed")

    # ---- bootstrap -------------------------------------------------------
    def bootstrap(self):
        COMMON.install_docker(self.values.get("DOCKER_INSTALL_MODE", "none").strip().lower(),
                              self.values.get("OFFLINE_PACKAGE_DIR", ""))
        engine, compose = COMMON.ensure_docker()
        for path, mode in ((self.state, 0o755), (self.tls_input, 0o755)):
            path.mkdir(parents=True, exist_ok=True, mode=mode)
            path.chmod(mode)
        # 秘密目录不在这里创建：prepare 要求它要么不存在（由 prepare 创建并交给服务账号），
        # 要么已是服务账号所有；事先以运维用户创建会被判定为元数据异常。
        for role in (*PUBLIC_ROLES, "blue"):
            (self.tls_input / role).mkdir(exist_ok=True, mode=0o755)
        self.ensure_workspace("keystore", "enrollment")
        log(f"bootstrap complete: Docker Engine {engine}, Compose {compose}")
        firewall = ", ".join(f"{port}/tcp ({role})" for role, port in self.ports.items())
        log(f"open these inbound ports on the host firewall for the approved client networks: {firewall}")
        log("outbound: the core container must reach the identity provider over HTTPS (443); "
            "the updater needs the signature mirror")

    # ---- certificates ----------------------------------------------------
    @property
    def entries(self):
        return [(role, self.hostnames[role]) for role in PUBLIC_ROLES]

    def certs_request(self, regenerate=False):
        self.ensure_workspace("keystore", "enrollment")
        if regenerate:
            self.values["REGENERATE_KEYS"] = "1"
        COMMON.adcs_request(self.enrollment / "outbox", self.keystore / "public", self.entries, self.values,
                            "stack.sh --env <answers.env>",
                            "把根 CA 与全部中间 CA 按签发顺序合并成一个 PEM 文件，路径填在应答文件的 `TRUSTED_CA_FILE`："
                            f"`{self.ca_file or '<set TRUSTED_CA_FILE in the answers>'}`。核心容器据此信任身份源的 HTTPS 证书；"
                            "导入证书时也用它验证证书链。")

    def certs_import(self, inbox):
        self.ensure_workspace("keystore", "enrollment")
        staged = COMMON.adcs_import(inbox, self.keystore / "public", self.entries, self.ca_file,
                                    int(self.values.get("MIN_CERT_DAYS", "14")))
        step("安装到 TLS 输入目录")
        summary = {}
        for role, (pem, key, facts) in staged.items():
            COMMON.install_server_certificate(self.tls_input / role, pem, key)
            summary[role] = {"subject": facts["subject"], "issuer": facts["issuer"],
                             "not_after": facts["not_after"].strftime("%Y-%m-%d"), "sha256": facts["fingerprint"]}
        COMMON.write_private(self.enrollment / "imported.json", json.dumps(summary, indent=2) + "\n")
        log("certificates installed: " + ", ".join(f"{role} (until {item['not_after']})" for role, item in summary.items()))

    # ---- 内部 PKI --------------------------------------------------------
    def internal_pki(self, renew_ca=False):
        ca_days = int(self.values.get("INTERNAL_CA_DAYS", INTERNAL_DEFAULTS["ca_days"]))
        leaf_days = int(self.values.get("INTERNAL_LEAF_DAYS", INTERNAL_DEFAULTS["leaf_days"]))
        crl_days = int(self.values.get("INTERNAL_CRL_DAYS", INTERNAL_DEFAULTS["crl_days"]))
        require(1 <= leaf_days < ca_days <= 36500 and leaf_days <= crl_days <= 36500,
                "INTERNAL_CA_DAYS, INTERNAL_LEAF_DAYS and INTERNAL_CRL_DAYS must satisfy 1 <= leaf < ca and leaf <= crl")
        store = self.keystore / "internal"
        store.mkdir(parents=True, exist_ok=True, mode=0o700)
        # 由系统分配唯一目录名（0700）：同一秒内连续生成也不会撞名。
        output = Path(tempfile.mkdtemp(prefix="pki-", dir=self.stack_dir))
        step("内部 CA（蓝区 CA 与网关 CA 相互独立）")
        cas = {}
        for name in ("blue", "gateway"):
            certificate_path, key_path = store / f"{name}-ca.pem", store / f"{name}-ca.key"
            if renew_ca or not key_path.exists():
                certificate_path.unlink(missing_ok=True)
                COMMON.generate_key(key_path, "rsa-3072")
                COMMON.openssl("req", "-x509", "-key", key_path, "-sha256", "-days", ca_days,
                               "-subj", f"/CN=SFSS-{name}-CA/O=SFSS internal mTLS",
                               "-addext", "basicConstraints=critical,CA:TRUE",
                               "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", certificate_path)
                certificate_path.chmod(0o644)
                log(f"{name}-ca: created, valid {ca_days} days")
            (store / f"{name}.index").touch()
            if not (store / f"{name}.crlnumber").exists():
                (store / f"{name}.crlnumber").write_text("1000\n")
            (store / f"{name}.cnf").write_text(
                "[ca]\ndefault_ca=defaults\n[defaults]\n"
                f"database={store / (name + '.index')}\ncrlnumber={store / (name + '.crlnumber')}\n"
                f"certificate={certificate_path}\nprivate_key={key_path}\ndefault_md=sha256\ndefault_crl_days={crl_days}\n")
            cas[name] = (certificate_path, key_path)
        step("签发内部服务端与网关客户端证书")
        blue_key = output / "blue-server.key"
        COMMON.generate_key(blue_key, "rsa-2048")
        blue_common_name = self.deployment.profile["blue_common_name"]      # 蓝区内部主机名随部署方向变化
        self.internal_issue(cas["blue"], blue_common_name, blue_key, output / "blue-server.pem", leaf_days,
                            "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                            "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:" + blue_common_name + "\n")
        for zone, common_name in GATEWAY_COMMON_NAMES.items():
            key = output / f"{zone}-client.key"
            COMMON.generate_key(key, "rsa-2048")
            self.internal_issue(cas["gateway"], common_name, key, output / f"{zone}-client.pem", leaf_days,
                                "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                                "extendedKeyUsage=clientAuth\n")
        for name, (certificate_path, _key) in cas.items():
            COMMON.openssl("ca", "-config", store / f"{name}.cnf", "-gencrl", "-out", output / f"{name}-ca.crl.pem")
        step("整理为部署所需的目录结构")
        return {
            "blue": {"server.pem": output / "blue-server.pem", "server-key.pem": output / "blue-server.key",
                     "client-ca.pem": cas["gateway"][0], "client-ca.crl.pem": output / "gateway-ca.crl.pem"},
            **{zone: {"client.pem": output / f"{zone}-client.pem", "client-key.pem": output / f"{zone}-client.key",
                      "blue-ca.pem": cas["blue"][0], "blue-ca.crl.pem": output / "blue-ca.crl.pem"} for zone in ZONE_ROLES}}

    @staticmethod
    def internal_issue(ca, common_name, key, target, days, extensions):
        csr, extension_file = target.with_suffix(".csr"), target.with_suffix(".ext")
        extension_file.write_text(extensions)
        COMMON.openssl("req", "-new", "-sha256", "-key", key, "-subj", f"/CN={common_name}/O=SFSS internal mTLS", "-out", csr)
        COMMON.openssl("x509", "-req", "-sha256", "-in", csr, "-CA", ca[0], "-CAkey", ca[1], "-CAcreateserial",
                       "-days", days, "-extfile", extension_file, "-out", target)
        csr.unlink()
        extension_file.unlink()

    def pki_init(self):
        for role, names in INTERNAL_FILES.items():
            for name in names:
                require(not (self.tls_input / role / name).exists(),
                        f"{role}/{name} already exists: use 'pki rotate' to replace internal certificates")
        layout = self.internal_pki()
        for role, files in layout.items():
            target = self.tls_input / role
            target.mkdir(parents=True, exist_ok=True, mode=0o755)
            for name, source in files.items():
                COMMON.copy_private(source, target / name, 0o600 if "key" in name else 0o644)   # 私钥一创建就是 0600
        log("internal PKI installed into " + str(self.tls_input))
        log(f"CA private keys are kept in {self.keystore / 'internal'}; back them up with the deployment secrets")

    def pki_rotate(self, renew_ca=False):
        self.ensure_workspace("keystore")
        layout = self.internal_pki(renew_ca=renew_ca)
        self.deploy_tls(layout, "internal-mtls")
        for role, files in layout.items():
            for name, source in files.items():
                COMMON.copy_private(source, self.tls_input / role / name, 0o600 if "key" in name else 0o644)

    # ---- deploy ----------------------------------------------------------
    def deploy(self, offline_images=False, image_lock=None, expected_sha256=None):
        require(not (self.state / "data" / "sfss.db").exists(),
                "this state directory already holds a database; use 'start' or the upgrade runbook instead of deploy")
        missing = [f"{role}/{name}" for role, names in self.deployment.tls_files().items() for name in names
                   if not (self.tls_input / role / name).is_file()]
        require(not missing, "TLS input is incomplete; run 'certs import' and 'pki init' first. Missing: " + ", ".join(missing))
        self.ensure_workspace()
        if image_lock:
            self.manage("import-image-lock", "--image-lock", image_lock, "--expected-sha256", expected_sha256, output=True)
            commands = ("prepare",)
        else:
            flags = ["--offline-images"] if offline_images else []
            self.manage("lock-images", *flags, output=True)
            if self.values.get("S3_IMAGE_SOURCE", "").strip():
                self.manage("lock-s3", *flags, output=True)
            commands = ("prepare", "build")
        for command in commands:
            step(command)
            self.manage(command, output=True)
        step("初始化数据库与配置指纹" + ("，并创建对象存储桶" if self.values.get("SFSS_STORAGE_BACKEND") == "s3" else ""))
        self.manage("initialize", output=True)
        step("生产预检并启动")
        self.manage("up", output=True)
        self.wait_healthy()
        self.verify()

    def wait_healthy(self):
        step("等待容器健康")
        expected = self.expected_services()
        deadline = time.monotonic() + 480
        pending = [f"{name}:absent" for name in expected]
        while time.monotonic() < deadline:
            rows = self.containers()
            pending = []
            for name in expected:
                row = rows.get(name)
                if not row or row.get("State") != "running":
                    pending.append(f"{name}:{(row or {}).get('State', 'absent')}")
                elif row.get("Health") not in (None, "", "healthy"):
                    pending.append(f"{name}:{row.get('Health')}")
            if not pending:
                log("all containers running and healthy")
                return
            time.sleep(5)
        raise DeployError("containers did not become healthy in time: " + ", ".join(pending))

    # ---- verify ----------------------------------------------------------
    def identity_discovery(self):
        """从本机访问独立身份源的发现文档：按 issuer 中的主机名校验证书。"""
        issuer = urlparse(self.values["SFSS_SSO_ISSUER_URL"])
        hostname, port = issuer.hostname, issuer.port or 443
        try:
            addresses = sorted({item[4][0] for item in socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)})
        except socket.gaierror as exc:
            raise DeployError(f"the identity provider hostname {hostname} does not resolve on this host") from exc
        failure = None
        for address in addresses:
            try:
                return COMMON.https_request(address, port, hostname, issuer.path + "/.well-known/openid-configuration",
                                            self.ca_file)
            except OSError as exc:
                failure = exc
        raise DeployError(f"the identity provider {hostname}:{port} is unreachable from this host: {failure}")

    def verify(self):
        results = []

        def record(ok, message):
            results.append(ok)
            print(f"{'PASS' if ok else 'FAIL'}: {message}", flush=True)

        step("容器")
        rows = self.containers()
        for name in self.expected_services():
            row = rows.get(name) or {}
            record(row.get("State") == "running", f"container {name} is running ({row.get('Status', 'absent')})")
        step("证书链（按主机名校验，连接到发布地址）")
        for role in PUBLIC_ROLES:
            hostname = self.hostnames[role]
            try:
                _status, _headers, _body, peer = COMMON.https_request(
                    self.bind, self.ports[role], hostname, "/", self.ca_file)
                remaining = COMMON.days_left(peer)
                record(remaining >= 30, f"{role}: {hostname} presents a trusted certificate valid {remaining} more days")
            except (OSError, ValueError) as exc:
                record(False, f"{role}: TLS check failed for {hostname}: {exc}")
        step("管理面与就绪")
        ready = self.get("admin", "/ready")
        report = json.loads(ready[2] or b"{}") if ready[0] == 200 else {}
        record(report.get("status") == "ready", f"admin /ready reports ready (HTTP {ready[0]})")
        metrics = self.get("admin", "/metrics")
        record(metrics[0] == 200 and b"sfss_runtime_accepted 1" in metrics[2],
               "runtime configuration is accepted (sfss_runtime_accepted 1)")
        step("门户")
        for role in ZONE_ROLES:
            # 每个门户在自己域名加端口的根路径上出页面；按门户名区分的路径不再提供。
            page = self.get(role, "/")
            record(page[0] == 200 and "strict-transport-security" in page[1] and self.get(role, f"/{role}")[0] == 404,
                   f"{role} portal answers at / over HTTPS with HSTS, and no longer at /{role} (HTTP {page[0]})")
        step("身份源对接（独立部署的 Keycloak）")
        issuer = self.values["SFSS_SSO_ISSUER_URL"]
        try:
            status, _headers, body, _peer = self.identity_discovery()
            record(status == 200 and json.loads(body or b"{}").get("issuer") == issuer,
                   f"identity provider discovery is reachable with a trusted certificate (HTTP {status})")
        except (OSError, ValueError) as exc:
            record(False, f"identity provider check failed: {exc}")
        for role in ZONE_ROLES:
            probe = self.get(role, "/v1/auth/sso/login?probe=1")
            record(probe[0] == 200 and probe[2] == b'{"sso": true}', f"{role} portal offers single sign-on")
            start = self.get(role, "/v1/auth/sso/login")
            location = start[1].get("location", "")
            host = self.hostnames[role] if self.ports[role] == 443 else f"{self.hostnames[role]}:{self.ports[role]}"
            callback = urlencode({"redirect_uri": f"https://{host}/v1/auth/sso/callback"})
            record(start[0] == 302 and location.startswith(issuer + "/protocol/openid-connect/auth") and callback in location,
                   f"{role} sign-in redirects to the identity provider with the registered callback "
                   "(the core reached it over HTTPS)")
        step("统一入口")
        root = self.get("landing", "/")
        admin = self.get("landing", "/admin")
        # 本机的来源地址不属于任何区域网段：根路径必须 403；/admin 仅在管理网段内才是 302，否则 404。
        record(root[0] == 403 and admin[0] in (302, 404),
               f"landing entry answers this host as configured (/ -> {root[0]}, /admin -> {admin[0]})")
        record("set-cookie" not in root[1] and "set-cookie" not in admin[1], "landing entry sets no cookie")
        step("路由隔离（未登录探测）")
        record(self.get("green", "/v1/admin/audit")[0] == 404, "admin API is absent at the green edge")
        direction = self.deployment.direction
        if direction == "bidirectional":
            # 双向：两个数据区边缘都有上传接口（绿区提交传入、红区提交外发），审批人的路径在两个网关都被转发——
            # 谁能处理由核心判定（红区登录后是 403）。各方向只在落地的那一侧下载：绿区没有传入下载，红区没有外发下载。
            record(self.get("red", "/v1/admin/audit")[0] == 404, "admin API is absent at the red edge")
            # 探测用方法门允许 GET 的路径：网关对未登录请求放行到核心，核心答 401；网关没有这个 location 时是 404。
            for zone, what in (("green", "inbound uploads"), ("red", "outbound submissions")):
                record(self.get(zone, "/v1/uploads/00000000-0000-0000-0000-000000000000")[0] == 401,
                       f"upload session API is routed at the {zone} edge ({what}; sign-in required)")
            record(self.get("green", "/v1/objects/00000000-0000-0000-0000-000000000000/download")[0] == 404,
                   "inbound download API is absent at the green edge")
            record(self.get("red", "/v1/outbound/00000000-0000-0000-0000-000000000000/download")[0] == 404,
                   "outbound download API is absent at the red edge")
            record(self.get("red", "/v1/objects/00000000-0000-0000-0000-000000000000/download")[0] == 401 and
                   self.get("green", "/v1/outbound/00000000-0000-0000-0000-000000000000/download")[0] == 401,
                   "each direction downloads where its files land (red: inbound, green: outbound; sign-in required)")
            record(self.get("green", "/v1/approvals/pending")[0] == 401 and self.get("red", "/v1/approvals/pending")[0] == 401,
                   "approver to-do list is routed at both data edges (who may handle approvals is the core's rule)")
        else:
            # 单向：上传只发生在上传区（入站是绿区、出站是红区），下载只发生在下载区（相反）：另一侧的边缘必须没有这个接口
            upload_zone, download_zone = ("green", "red") if direction == "inbound" else ("red", "green")
            record(self.get(download_zone, "/v1/uploads")[0] in (404, 405), f"upload API is absent at the {download_zone} edge")
            record(self.get(upload_zone, "/v1/objects/00000000-0000-0000-0000-000000000000/download")[0] == 404,
                   f"download API is absent at the {upload_zone} edge")
        step("结果")
        require(all(results), f"verify failed: {results.count(False)} of {len(results)} checks did not pass")
        log(f"verify passed: {len(results)} checks")

    def get(self, role, path):
        return COMMON.https_request(self.bind, self.ports[role], self.hostnames[role], path, self.ca_file)

    # ---- 运行维护 --------------------------------------------------------
    def deploy_tls(self, files, label, history=None):
        """停机更换状态目录中的证书文件，重新封存配置指纹后恢复服务。

        `history` 是本次更换的留证目录：新文件的副本与被替换下来的旧文件都保存在这里。
        """
        history = history or Path(tempfile.mkdtemp(prefix=f"{label}-", dir=history_root(self, "tls-history")))
        step("停止服务（更换证书需要停机）")
        self.manage("down")
        plan = {}
        for role, entries in files.items():
            for name, source in entries.items():
                COMMON.copy_private(source, history / f"{role}__{name}", 0o600)
                plan.setdefault(role, {})[name] = 0o400 if "key" in name else 0o444
        installed = sh(["docker", "run", "--rm", "--network", "none", "--read-only", "--user", "0:0", "--cap-drop", "ALL",
                        "--cap-add", "CHOWN", "--cap-add", "FOWNER", "--cap-add", "DAC_OVERRIDE",
                        "--security-opt", "no-new-privileges:true",
                        "--mount", f"type=bind,src={history},dst=/change", "--mount", f"type=bind,src={self.state / 'tls'},dst=/tls",
                        self.locked_python_image(), "python", "-c", INSTALL_SCRIPT, json.dumps(plan)], check=False)
        if installed.returncode:
            raise DeployError(f"{label} failed before any file changed; the service remains stopped. Details: "
                              f"{installed.stderr.decode(errors='replace').strip()[-300:]}")
        try:
            step("重新封存配置指纹")
            self.manage("fingerprint", output=True)
            step("启动并预检")
            self.manage("up", output=True)
        except DeployError as exc:
            raise DeployError(f"{label} failed and the service remains stopped; previous TLS files are kept in "
                              f"{history}/previous. Fix the cause and run 'start'. Cause: {exc}") from exc
        self.wait_healthy()
        self.verify()

    def locked_python_image(self):
        return json.loads((self.config / "images.lock.json").read_text())["PYTHON_IMAGE"]

    def renew(self, role, certificate_file, key_file):
        require(role in PUBLIC_ROLES, f"--role must be one of {', '.join(PUBLIC_ROLES)}")
        certificate_file, key_file = Path(certificate_file).absolute(), Path(key_file).absolute()
        require(certificate_file.is_file() and key_file.is_file(), "--certificate and --private-key must exist")
        min_days = int(self.values.get("MIN_CERT_DAYS", "14"))
        leaf, returned = COMMON.leaf_matching(certificate_file, key_file)
        COMMON.check_server_certificate(leaf, self.hostnames[role], key_file, self.ca_file, min_days)
        self.ensure_workspace()
        staging = Path(tempfile.mkdtemp(prefix=f"{role}-", dir=history_root(self, "renew")))
        COMMON.install_server_certificate(staging, COMMON.full_chain(leaf, returned, self.ca_file), key_file)
        self.deploy_tls({role: {"server.pem": staging / "server.pem", "server-key.pem": staging / "server-key.pem"}},
                        f"renew-{role}", history=staging)
        # 部署成功后同步 TLS 输入目录，避免以后重新部署时仍使用旧证书。
        for name, mode in (("server.pem", 0o644), ("server-key.pem", 0o600)):
            COMMON.copy_private(staging / name, self.tls_input / role / name, mode)

    def start(self):
        self.manage("up", output=True)
        self.wait_healthy()
        self.verify()

    def stop(self, grace=300):
        if self.containers():
            sh(self.compose_command("stop", "-t", str(grace)))
        log("services stopped; persistent data is preserved")

    def offline_operation(self, command, *arguments):
        if (self.containers().get("core") or {}).get("State") == "running":
            self.stop()
        result = self.manage(command, *arguments, output=True)
        print(json.dumps(result, ensure_ascii=False), flush=True)
        log(f"{command} finished while the service is stopped; run 'start' to resume")
        return result

    def status(self):
        rows = self.containers()
        if not rows:
            log("no containers exist for this deployment")
            return
        for name in sorted(rows):
            log(f"  {name:<10} {rows[name].get('State', '?'):<10} {rows[name].get('Status', '')}")
        log("run 'verify' for the full post-deployment checks")

    def admin_password(self):
        log("sets or resets the password of the local emergency administrator 'admin' on this host; "
            "the web console can neither create local accounts nor set passwords")
        self.stop()
        # 交互式：口令由 sfss-admin 在终端里提示输入，不经过命令行参数或文件。
        completed = subprocess.run([str(item) for item in self.compose_command(
            "run", "--rm", "--no-deps", "--entrypoint", "sfss-admin", "core", "init-admin", "--data-dir", self.deployment.data_dir)])
        require(completed.returncode == 0,
                "init-admin did not complete (the password needs at least 8 characters, and an existing account "
                "named admin must already be a platform administrator).")
        # init-admin 写入的 admin_initialized 属于 system_config，计入配置指纹；不重新封存，预检会拒绝启动。
        step("重新封存配置指纹")
        self.manage("fingerprint", output=True)
        self.manage("up", output=True)
        self.wait_healthy()

    def smtp_password(self):
        """设置或更换审批邮件的 SMTP 口令：在终端里输入两遍，经一次性容器写进私有文件。

        口令只经标准输入传给 manage.sh，不出现在命令行参数、应答文件、日志或审计里。核心只在真的要发信时才读这个
        文件：不用停服、不用重启，也不用重新封存（这个文件不计入配置封存）。邮件通知本身在管理台「审批流程」页开启。
        """
        log("sets or replaces the SMTP password used for approval e-mail; type it twice")
        first = getpass.getpass("SMTP password: ")
        second = getpass.getpass("SMTP password (repeat): ")
        require(first and first == second, "the two entries must match and must not be empty")
        result = self.manage("smtp-password", output=True, data=first.encode("ascii") + b"\n")
        require(result.get("stored") is True, "manage.sh smtp-password did not confirm that the password was stored")
        print(f"SMTP password stored in the deployment's private directory for {result.get('endpoint', 'the configured mail server')}. "
              "The core picks it up the next time it sends mail; no restart and no re-seal are needed.", flush=True)
        print("The password is used only for that server: if the mail server is changed on the console, mail is not sent "
              "until the password is set again for the new one.", flush=True)

    def revoke_local_password(self, username):
        """撤销一个账号的本地口令（此后只能经企业 SSO 登录）。口令表不计入配置指纹，无需重新封存。"""
        require(username and " " not in username, "--username must be a single account name")
        log(f"removing the local password of {username}; at least one platform administrator must keep one")
        self.stop()
        # sfss-admin 需要独占数据目录：核心必须处于停止状态，因此经由一次性容器执行。
        self.manage("revoke-local-password", "--username", username, output=True)
        self.manage("up", output=True)
        self.wait_healthy()

    def access_policy(self, only=None):
        """显示数据库里记录的网络访问白名单——管理台「传输配置」里只读显示的就是这条记录。

        only：只显示这几个名单（ACCESS_LISTS 的键；access show admin 这样用），没给的照旧显示全部。
        """
        policy = self.manage("show-access-policy", output=True)
        log("网络访问白名单：保存在数据库里；网页上只读。")
        log_folded("  修改只能在主机上以 root 执行：access add / remove / set（写法见 access --help）")
        shown_portal = []
        for _name, (_option, field, label) in ACCESS_LISTS.items():
            if only and _name not in only:
                continue
            if not only and field.startswith("landing_") and not (policy.get("landing_green_cidrs") or policy.get("landing_red_cidrs")):
                continue
            log(f"  {plain_label(label)}")
            empty = "不限制" if field.endswith("_portal_cidrs") else "—"
            for line in fold_list("      ", list(policy.get(field) or []) or [empty]):
                log(line)
            if policy.get(field) and field.endswith("_portal_cidrs"):
                shown_portal.append(_name)
        if shown_portal:
            log_folded("  门户名单由区域网关执行；服务器自己的地址始终放行，供健康检查、部署验证和本机的 status 使用")
        if policy.get("recorded"):
            when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(policy["updated_at"])) if policy.get("updated_at") else "未知"
            log(f"  最后写入：{when}（{policy.get('updated_by') or 'unknown'}）；每次修改都记入审计日志")
        else:
            log("  尚未写入数据库：当前使用部署应答文件里的初始值")

    def access(self, plan, confirmed):
        """access 命令（短写法）：把几段“操作 名单 网段”折算成 set_access_policy 的参数。

        校验、确认、停服、写入数据库、重新封存和启动都在 set_access_policy 里，与长选项写法是同一段代码。
        """
        replace = {name: None for name in ACCESS_LISTS}
        add = {name: "" for name in ACCESS_LISTS}
        remove = {name: "" for name in ACCESS_LISTS}
        targets = {"set": replace, "add": add, "remove": remove}
        short = {name: alias for alias, name in ACCESS_NAMES.items()}
        verbs = {}
        for verb, lists, _networks in plan:
            for name in lists:
                verbs.setdefault(name, set()).add(verb)
        for name, used in verbs.items():
            require("set" not in used or len(used) == 1,
                    f"{short[name]} 在这条命令里既整体替换（set）又加减（add / remove）：整体替换已经给出了名单的全部内容，两者只能选一种")
        for verb, lists, networks in plan:
            for name in lists:
                if verb == "set":
                    replace[name] = ",".join(networks)                 # 空列表 → ""：门户名单取消限制
                else:
                    targets[verb][name] = ",".join(filter(None, (targets[verb][name], ",".join(networks))))
        self.set_access_policy(replace["management"], replace["landing_green"], replace["landing_red"], confirmed,
                               add=add, remove=remove, green_portal=replace["green_portal"], red_portal=replace["red_portal"])

    def set_access_policy(self, management, landing_green, landing_red, confirmed, add=None, remove=None,
                          green_portal=None, red_portal=None):
        """修改网络访问白名单：只有本机的 root 可以执行。

        每个名单（管理来源、统一入口的绿区来源、红区来源、绿区门户与红区门户各自的访问来源）都可以单独改：
        整体替换用 --<名字>-cidrs 给出完整名单；
        只加减几个网段用 --add-<名字>-cidrs / --remove-<名字>-cidrs，没提到的网段保持不变。几个名单可以写在同一条
        命令里，服务只重启一次。同一个名单不能既整体替换又增量修改。
        写入数据库 → 用数据库记录重新渲染网关与核心配置 → 重新封存配置指纹 → 启动并等待健康。服务中断约 1 到 2 分钟。
        """
        require(os.geteuid() == 0,
                "set-access-policy must be run as root on this host: the access policy can only be changed on the host")
        add, remove = add or {}, remove or {}
        given = {"management": management, "landing_green": landing_green, "landing_red": landing_red,
                 "green_portal": green_portal, "red_portal": red_portal}
        require(any(value is not None for value in given.values()) or any(add.values()) or any(remove.values()),
                "nothing to change: 至少给出一个名单选项（加网段 --add-…、减网段 --remove-… 或整体替换 --<名单>-cidrs）；"
                "写法和示例见 set-access-policy --help")
        # 所有校验都在停服之前做：命令行上的值不合法、要减的网段不在名单里、改完两个名单重叠、管理来源变空，
        # 都直接报错并保持现状，不让一次笔误白白造成一次重启。
        current = self.manage("show-access-policy", output=True)
        require(current.get("recorded"), "no access policy is recorded in the database; deploy first")

        def canonical(text):
            try:
                return str(ipaddress.ip_network(str(text).strip(), strict=False))
            except ValueError as exc:
                raise COMMON.DeployError(f"invalid network: {text.strip()!r} ({exc})") from None

        def split(text):
            return [canonical(value) for value in text.split(",") if value.strip()]

        before, after, passed, touched = {}, {}, {}, {}
        for name, (option, field, _label) in ACCESS_LISTS.items():
            adds = split(add.get(name, "")) if add.get(name) else []
            removes = split(remove.get(name, "")) if remove.get(name) else []
            require(given[name] is None or not (adds or removes),
                    f"--{option} replaces the whole list: do not combine it with --add-{option} / --remove-{option}")
            before[field] = [canonical(value) for value in current.get(field) or []]
            after[field] = split(given[name]) if given[name] is not None else list(before[field])
            for network in removes:
                require(network in after[field],
                        f"--remove-{option}: {network} is not in the list, which holds: {', '.join(after[field]) or '—'}")
                after[field].remove(network)
            for network in adds:
                if network not in after[field]:
                    after[field].append(network)
            touched[name] = given[name] is not None or adds or removes
            passed[name] = given[name] is not None or after[field] != before[field]   # 没给也没变的名单不传给 manage
        require(after["management_source_cidrs"], "the management source networks must keep at least one network")
        for green in after["landing_green_cidrs"]:
            for red in after["landing_red_cidrs"]:
                if ipaddress.ip_network(green).overlaps(ipaddress.ip_network(red)):
                    raise COMMON.DeployError(f"the landing green and red source networks must not overlap: {green} is in both lists")
        log("网络访问白名单（带 * 的是本次要改的）：")
        for _name, (option, field, label) in ACCESS_LISTS.items():
            changed = after[field] != before[field]
            empty = "不限制" if field.endswith("_portal_cidrs") else "—"
            log(f"  {'*' if changed else ' '} {plain_label(label)}")
            if not changed:
                for line in fold_list("      ", before[field] or [empty]):
                    log(line)
                continue
            # 现在的名单、加了什么、去了什么各占一行：不用拿前后两串网段自己比；没有加减的不印
            added = [value for value in after[field] if value not in before[field]]
            gone = [value for value in before[field] if value not in after[field]]
            for title, values in (("现在：", before[field] or [empty]), ("加上：", added), ("减去：", gone)):
                for line in fold_list("      " + title, values) if values else ():
                    log(line)
        if not any(after[field] != before[field] for field in after):
            log("没有变化：数据库里的记录已经是这个值。")
            return None
        if not confirmed:
            require(sys.stdin.isatty(), "refusing to change the access policy without confirmation; rerun with --yes")
            answer = input("写入数据库并重启服务（约 1 到 2 分钟）？输入 yes 继续: ").strip().lower()
            require(answer == "yes", "cancelled: nothing was changed")
        step("停止服务（保留数据）")
        self.stop()
        step("把白名单写入数据库，并重新渲染网关与核心配置")
        flags = []
        for name, (option, field, _label) in ACCESS_LISTS.items():
            if passed[name]: flags += [f"--{option}", ",".join(after[field])]
        result = self.manage("set-access-policy", *flags, output=True)
        # 这条记录计入配置指纹：不重新封存，预检会拒绝启动。
        step("重新封存配置指纹")
        self.manage("fingerprint", output=True)
        self.manage("up", output=True)
        self.wait_healthy()
        log_folded("白名单已写入数据库并生效：改动已记入审计日志，管理台「传输配置”里的“访问来源”随即显示新值")
        return result

    def upgrade_release(self, image_lock, expected_sha256, backup_output, confirmed):
        """更换发布包而不重置数据（原地升级）：停服 → 停机备份 → 换核心镜像、重新渲染并封存 → 预检 → 启动 → 验证。

        只适用于两个发布包之间仅有核心与更新器镜像不同的情况；基础镜像、容器编排或数据库结构有变化的发布包仍需
        全新部署，manage.sh 会列出不能原地升级的原因。新版本没有通过验证时自动回到上一个发布包。服务中断约 2 到 3 分钟。
        """
        require(os.geteuid() == 0,
                "upgrade-release must be run as root on this host: the release can only be changed on the host")
        require(image_lock and expected_sha256, "nothing to install: pass --image-lock and --expected-sha256")
        installed = json.loads((self.config / "images.lock.json").read_text()).get("release_id")
        try:
            release = json.loads(Path(image_lock).read_text()).get("release_id")
        except (OSError, ValueError):
            release = None
        log(f"发布包：{installed} → {release}（原地升级：数据、账号、证书与秘密都保留）")
        log(f"升级前先做停机备份：{backup_output or self.deployment.profile['backup_dir'] + '/ 下的默认文件名'}")
        if not confirmed:
            require(sys.stdin.isatty(), "refusing to change the release without confirmation; rerun with --yes")
            answer = input("停机备份并升级（服务中断约 2 到 3 分钟）？输入 yes 继续: ").strip().lower()
            require(answer == "yes", "cancelled: nothing was changed")
        step("停止服务（保留数据）")
        self.stop()
        step("停机备份；换上新发布包的镜像，重新渲染并封存配置")
        try:
            result = self.manage("upgrade-release", "--image-lock", image_lock, "--expected-sha256", expected_sha256,
                                 *(["--backup-output", backup_output] if backup_output else []), output=True)
        except DeployError as exc:
            # 没换成（例如这个发布包需要全新部署），或 manage.sh 中途失败并已恢复成升级前的样子：
            # 把上一个发布包启动回来，不让服务停在停止状态；原因照常报告。
            step(f"发布包没有更换，重新启动 {installed}")
            try:
                self.manage("up", output=True)
                self.wait_healthy()
            except (DeployError, OSError, ValueError) as restart:
                raise DeployError(f"the release was not changed ({exc}) and {installed} did not start again "
                                  f"({restart}): the service is stopped. Fix the cause, then run 'start'") from exc
            raise DeployError(f"the release was not changed and {installed} is running again. Cause: {exc}") from exc
        try:
            step("生产预检并启动新版本")
            self.manage("up", output=True)
            self.wait_healthy()
            step("验证新版本")
            self.verify()
            status, _, body, _ = self.get("admin", "/ready")
            running = json.loads(body or b"{}").get("configuration", {}).get("release_id") if status == 200 else None
            require(running == result["release"], f"the running core reports release {running}, not {result['release']}")
        except (DeployError, OSError, ValueError) as exc:
            log(f"新版本没有通过验证：{exc}")
            step("回到上一个发布包：恢复升级前的镜像锁、配置与应答文件")
            try:
                rolled = self.manage("rollback-release", "--snapshot", result["snapshot"], output=True)
                for problem in rolled.get("problems") or []:
                    log(f"回退时有问题：{problem}")
                self.manage("up", output=True)
                self.wait_healthy()
            except (DeployError, OSError, ValueError) as rollback:
                raise DeployError(f"release upgrade to {result['release']} failed ({exc}) and the rollback failed too "
                                  f"({rollback}); the service is stopped. Snapshot: {result['snapshot']}; "
                                  f"data backup: {result['backup']['output']}") from rollback
            # 上一个发布包已恢复并运行。此后的验证若仍失败，原因就不在新发布包上（例如身份服务暂时不可达）：附带报告。
            try:
                self.verify()
                still_failing = ""
            except DeployError as remaining:
                still_failing = f" Verification still fails after the rollback, so for a reason of its own: {remaining}"
            raise DeployError(f"release upgrade to {result['release']} did not pass verification and was rolled back to "
                              f"{result['previous']}; that release is running again. Cause: {exc}.{still_failing} "
                              f"Data backup taken before the upgrade: {result['backup']['output']}") from exc
        backup = result["backup"]
        # 成功时也打印配置快照：之后要手工回到上一个发布包（manage.sh rollback-release --snapshot …）用的就是它，
        # 只在失败时才报出来，运维事后得靠修改时间去猜（2026-12-24 回退 REL-2026.12.23-02 时就是这样找的）。
        log(f"已从 {result['previous']} 升级到 {result['release']}，数据保留。停机备份：{backup['output']}（SHA-256 {backup['sha256']}）；"
            f"配置快照：{result['snapshot']}（之后要回到 {result['previous']}，用它执行 manage.sh rollback-release --snapshot）")
        return result


COMMANDS = {
    "check-host": "只读体检：应答文件、操作系统、Docker、目录、端口、DNS、部署输入",
    "bootstrap": "安装 Docker 与 Compose（DOCKER_INSTALL_MODE 决定来源），创建部署目录；需要 root；可重复执行",
    "certs request": "生成企业 CA（AD CS）证书的私钥与 CSR，并产出提交用的 submit.cmd 与说明",
    "certs import": "校验 AD CS 签发的证书并安装到 TLS 输入目录（--inbox 目录）",
    "pki init": "生成内部 mTLS 证书（蓝区入口与三个网关）并安装；CA 私钥保存在 STACK_DIR",
    "deploy": "首次部署：锁定镜像、prepare、build、initialize、预检、启动、验证",
    "verify": "部署后验证：容器、证书链、就绪、身份源对接、统一入口、路由隔离",
    "status": "列出容器状态（完整检查请用 verify）",
    "start": "预检后启动全部服务并验证",
    "stop": "停止全部服务（保留容器与数据；--grace 秒）",
    "backup": "停止服务后导出停机备份（--output 文件）；完成后保持停止",
    "export-audit": "停止服务后导出审计（--output 文件）；完成后保持停止",
    "restore-drill": "恢复演练（--archive、--expected-sha256、--output 新目录）",
    "renew": "更换一张企业 CA 证书：--role green|red|admin|landing --certificate 文件 --private-key 文件",
    "pki rotate": "轮换内部 mTLS 证书（--renew-ca 同时更换内部 CA）",
    "admin-password": "设置或重置本地应急管理员 admin 的口令（只能在主机上执行；交互式输入；不存在时创建该账号）",
    "smtp-password": "设置或更换审批邮件的 SMTP 口令（只能在主机上执行；交互式输入两遍；写入私有文件，不用重启）",
    "revoke-local-password": "撤销一个账号的本地口令：--username <账号>（此后只能经企业 SSO 登录）",
    "access": "访问来源（五个名单）：show 查看；add / remove 加、减网段；set 整体替换。例：access add admin 10.13.13.156（仅 root；修改要停服重启，约 1 到 2 分钟）",
    "access-policy": "显示数据库里记录的网络访问白名单（管理台与统一入口的来源网段、各门户允许访问的来源；网页只读）",
    "set-access-policy": "修改网络访问白名单（长选项写法，留给已有脚本；日常用 access）。仅 root，修改要停服重启；写法和示例见 set-access-policy --help",
    "upgrade-release": "更换发布包而不重置数据（原地升级，只能以 root 在本机执行）：--image-lock <新发布包的 images.lock.json> --expected-sha256 <摘要>；停机备份、换核心镜像、重新渲染封存、启动并验证，未通过验证自动回退",
}


def main(argv=None):
    parser = argparse.ArgumentParser(prog="stack.sh", description="SFSS V1 production deployment (inbound, outbound or bidirectional)",
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--env", required=True, help="literal answers file (see answers.production.env.example)")
    commands = parser.add_subparsers(dest="command", required=True, metavar="command")
    groups = {}
    for name, help_text in COMMANDS.items():
        sub = commands.add_parser(name, help=help_text, description=help_text)
        if name == "access":
            # 同 set-access-policy 的排法：一行用法、说明和名单、示例在前；位置参数只有一段，放在最后当参考。
            sub.description, sub.usage = ACCESS_INTRO + "\n\n" + ACCESS_EXAMPLES, ACCESS_USAGE
            sub.formatter_class = AccessPolicyHelpFormatter
            sub._positionals.title = "参数"
            sub._optionals.title = "通用选项"
            sub.add_argument("words", nargs="*", metavar="操作 名单 网段 …",
                             help="见上面的操作、名单和示例")
            sub.add_argument("--yes", action="store_true", help="免确认（ssh 一条命令远程执行时必须加）")
        if name == "set-access-policy":
            # 用法一行、说明和示例原样输出：16 个选项在用法里排十几行，运维看不全。
            # 顺序：用法 → 说明 → 示例（最要紧的先看到）→ 按名单分组的选项（当参考查）。
            sub.description, sub.usage = ACCESS_POLICY_INTRO + "\n\n" + ACCESS_POLICY_EXAMPLES, ACCESS_POLICY_USAGE
            sub.formatter_class = AccessPolicyHelpFormatter
            sub._optionals.title = "通用选项"
        if name == "certs request":
            sub.add_argument("--regenerate-keys", action="store_true", help="discard existing private keys and generate new ones")
        if name == "certs import":
            sub.add_argument("--inbox", required=True, help="directory holding <role>.cer/.crt/.pem/.p7b returned by the CA")
        if name == "deploy":
            mode = sub.add_mutually_exclusive_group()
            mode.add_argument("--offline-images", action="store_true", help="reuse local base images; build still needs package sources")
            mode.add_argument("--image-lock", help="use approved prebuilt images loaded with docker load; no target build")
            sub.add_argument("--expected-sha256", help="independently approved SHA-256 of the build host image lock")
        if name in ("backup", "export-audit"):
            sub.add_argument("--output", required=True, help="new absolute path of the export file")
        if name == "restore-drill":
            sub.add_argument("--archive", required=True)
            sub.add_argument("--expected-sha256", required=True)
            sub.add_argument("--output", required=True, help="new absolute directory for the restored data")
        if name == "renew":
            sub.add_argument("--role", required=True, choices=PUBLIC_ROLES)
            sub.add_argument("--certificate", required=True)
            sub.add_argument("--private-key", required=True)
        if name == "pki rotate":
            sub.add_argument("--renew-ca", action="store_true", help="also replace the two internal CAs")
        if name == "stop":
            sub.add_argument("--grace", type=int, default=300, help="seconds to wait for in-flight transfers before stopping")
        if name == "revoke-local-password":
            sub.add_argument("--username", required=True, help="account whose local password is removed")
        if name == "upgrade-release":
            sub.add_argument("--image-lock", required=True, help="images.lock.json of the new release, whose images are already loaded with docker load")
            sub.add_argument("--expected-sha256", required=True, help="independently approved SHA-256 of that image lock")
            sub.add_argument("--backup-output", help="new absolute path of the data backup taken before the upgrade")
            sub.add_argument("--yes", action="store_true", help="apply without the interactive confirmation")
        if name == "set-access-policy":
            for list_name, (option, _field, label) in ACCESS_LISTS.items():
                group = sub.add_argument_group(label)
                group.add_argument(f"--add-{option}", metavar="网段", help="加网段（推荐）：其余不变")
                group.add_argument(f"--remove-{option}", metavar="网段", help="减网段：要减的须在名单里")
                group.add_argument(f"--{option}", metavar="网段", help=ACCESS_POLICY_REPLACE_HELP[list_name])
            sub.add_argument("--yes", action="store_true",
                             help="免确认（ssh 一条命令远程执行时必须加）")
        if " " in name:
            group, action = name.split()
            if group not in groups:
                groups[group] = commands.add_parser(group).add_subparsers(required=True)
            # Also retain the original single-token spelling for existing scripts.
            nested = groups[group].add_parser(action, parents=[sub], add_help=False, help=help_text)
            nested.set_defaults(command=name)
    args = parser.parse_args(argv)
    try:
        stack = Stack(args.env)
        if args.command == "check-host":
            stack.check_host()
        elif args.command == "bootstrap":
            stack.bootstrap()
        elif args.command == "certs request":
            stack.certs_request(args.regenerate_keys)
        elif args.command == "certs import":
            stack.certs_import(Path(args.inbox).absolute())
        elif args.command == "pki init":
            stack.ensure_workspace("keystore")
            stack.pki_init()
        elif args.command == "pki rotate":
            stack.pki_rotate(args.renew_ca)
        elif args.command == "deploy":
            if bool(args.image_lock) != bool(args.expected_sha256):
                parser.error("--image-lock and --expected-sha256 must be specified together")
            stack.deploy(args.offline_images, args.image_lock, args.expected_sha256)
        elif args.command == "verify":
            stack.verify()
        elif args.command == "status":
            stack.status()
        elif args.command == "start":
            stack.start()
        elif args.command == "stop":
            stack.stop(args.grace)
        elif args.command in ("backup", "export-audit"):
            stack.offline_operation(args.command, "--output", args.output)
        elif args.command == "restore-drill":
            stack.offline_operation("restore", "--archive", args.archive, "--expected-sha256", args.expected_sha256,
                                    "--output", args.output)
        elif args.command == "renew":
            stack.renew(args.role, args.certificate, args.private_key)
        elif args.command == "admin-password":
            stack.admin_password()
        elif args.command == "smtp-password":
            stack.smtp_password()
        elif args.command == "revoke-local-password":
            stack.revoke_local_password(args.username)
        elif args.command == "access-policy":
            stack.access_policy()
        elif args.command == "access":
            plan = parse_access(args.words)
            if plan[0][0] == "show":
                stack.access_policy(plan[0][1] or None)
            else:
                stack.access(plan, args.yes)
        elif args.command == "set-access-policy":
            add = {name: getattr(args, "add_" + option.replace("-", "_")) for name, (option, _f, _l) in ACCESS_LISTS.items()}
            remove = {name: getattr(args, "remove_" + option.replace("-", "_")) for name, (option, _f, _l) in ACCESS_LISTS.items()}
            extra = {key: value for key, value in (("add", add), ("remove", remove)) if any(value.values())}
            for name, value in (("green_portal", args.green_portal_cidrs), ("red_portal", args.red_portal_cidrs)):
                if value is not None: extra[name] = value
            stack.set_access_policy(args.management_cidrs, args.landing_green_cidrs, args.landing_red_cidrs, args.yes, **extra)
        elif args.command == "upgrade-release":
            stack.upgrade_release(args.image_lock, args.expected_sha256, args.backup_output, args.yes)
    except DeployError as exc:
        print(f"\nERROR: {exc}", file=sys.stderr, flush=True)
        return 1
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"\nERROR: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
