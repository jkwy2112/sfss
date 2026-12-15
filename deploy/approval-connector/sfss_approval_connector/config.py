"""连接器的配置：一个 JSON 文件；秘密只从私有文件（属主可读写，0600）读取，文件里只写路径。"""
from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

MAX_SKEW = 900
HTTPS_URL = re.compile(r"https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)?")
LOOPBACK_HTTP = re.compile(r"http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]{1,5})?(/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)?")


class ConfigError(ValueError):
    pass


def read_secret(path: str, label: str) -> str:
    """读取一个秘密文件：必须是属主私有的普通文件，且不为空。"""
    info = Path(path)
    try:
        mode = os.stat(info).st_mode
    except OSError as exc:
        raise ConfigError(f"{label}文件不存在或不可读：{path}") from exc
    if not stat.S_ISREG(mode):
        raise ConfigError(f"{label}不是普通文件：{path}")
    if stat.S_IMODE(mode) & 0o077:
        raise ConfigError(f"{label}文件的权限必须是 0400 或 0600：{path}")
    value = info.read_text(encoding="utf-8").strip()
    if not value:
        raise ConfigError(f"{label}文件是空的：{path}")
    return value


@dataclass(frozen=True)
class Listener:
    host: str
    port: int
    cert: Optional[str] = None
    key: Optional[str] = None
    client_ca: Optional[str] = None
    url: str = ""

    @property
    def insecure(self) -> bool:
        return not self.cert

    def describe(self) -> Dict:
        return {"host": self.host, "port": self.port, "tls": bool(self.cert),
                "client_certificate_required": bool(self.client_ca), "url": self.url or None}


@dataclass(frozen=True)
class Config:
    state_path: str
    internal: Listener
    core_callback_url: str
    core_ca: str
    core_client_cert: str
    core_client_key: str
    submit_key: str = field(repr=False)
    callback_key: str = field(repr=False)
    public: Optional[Listener] = None
    wecom: Optional[Dict[str, str]] = field(default=None, repr=False)
    feishu: Optional[Dict[str, str]] = field(default=None, repr=False)
    allow_insecure: bool = False
    skew: int = 300

    def describe(self) -> Dict:
        """给 check 命令与健康检查看的配置摘要：没有秘密。"""
        return {"state_path": self.state_path, "internal": self.internal.describe(), "public": (self.public.describe() if self.public else None),
                "core_callback_url": self.core_callback_url,
                "channels": {name: (settings or {}).get("bot_id") or (settings or {}).get("app_id") or None
                             for name, settings in (("wecom", self.wecom), ("feishu", self.feishu)) if settings},
                "allow_insecure": self.allow_insecure, "max_clock_skew_seconds": self.skew}


def _listener(raw, label: str, problems: List[str], *, internal: bool, allow_insecure: bool) -> Optional[Listener]:
    if not isinstance(raw, dict) or not isinstance(raw.get("host"), str) or not raw["host"]:
        problems.append(f"{label}：缺少 host")
        return None
    port = raw.get("port")
    if not isinstance(port, int) or not 1 <= port <= 65535:
        problems.append(f"{label}：port 必须是 1 到 65535 的整数")
        return None
    cert, key, client_ca = raw.get("cert") or None, raw.get("key") or None, raw.get("client_ca") or None
    if cert or key:
        for name, path in (("cert", cert), ("key", key)):
            if not path or not Path(path).is_file():
                problems.append(f"{label}：{name} 文件不存在")
        if internal and not client_ca:
            problems.append(f"{label}：内部接口必须配置 client_ca（只接受由这把 CA 签发的客户端证书）")
    elif not allow_insecure:
        problems.append(f"{label}：没有配置证书；只有显式设置 allow_insecure=true（仅限本机开发）才可以不加密")
    if client_ca and not Path(client_ca).is_file():
        problems.append(f"{label}：client_ca 文件不存在")
    url = raw.get("url") or ""
    if url and not HTTPS_URL.fullmatch(url):
        problems.append(f"{label}：url 必须是以 https:// 开头的地址")
    return Listener(raw["host"], port, cert, key, client_ca, url.rstrip("/"))


def load(path: str) -> Config:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"读不到配置文件：{path}") from exc
    except ValueError as exc:
        raise ConfigError(f"配置文件不是合法的 JSON：{exc}") from exc
    config, problems = parse(data)
    if problems:
        raise ConfigError("配置有问题：\n  - " + "\n  - ".join(problems))
    return config


def parse(data: Dict) -> tuple:
    """校验并解析配置；读出秘密文件。返回 (Config, 问题列表)，有问题时 Config 为 None。"""
    problems: List[str] = []
    data = data if isinstance(data, dict) else {}
    allow_insecure = data.get("allow_insecure") is True
    state_path = data.get("state_path")
    if not isinstance(state_path, str) or not state_path.startswith("/"):
        problems.append("state_path 必须是绝对路径")
    internal = _listener(data.get("internal"), "internal", problems, internal=True, allow_insecure=allow_insecure)
    public = _listener(data.get("public"), "public", problems, internal=False, allow_insecure=allow_insecure) if data.get("public") else None
    core = data.get("core") if isinstance(data.get("core"), dict) else {}
    callback_url = str(core.get("callback_url") or "")
    if HTTPS_URL.fullmatch(callback_url):
        pass
    elif allow_insecure and LOOPBACK_HTTP.fullmatch(callback_url):
        pass                                              # 仅限本机开发：核心不经网关、只有明文 HTTP
    else:
        problems.append("core.callback_url 必须是核心（经管理面网关）的 https:// 地址")
    if not core.get("ca") or not Path(core["ca"]).is_file():
        problems.append("core.ca 文件不存在")
    if bool(core.get("client_cert")) != bool(core.get("client_key")):
        problems.append("core.client_cert 与 core.client_key 要么都配置（管理面网关要求客户端证书时），要么都不配置")
    for name in ("client_cert", "client_key"):
        if core.get(name) and not Path(core[name]).is_file():
            problems.append(f"core.{name} 文件不存在")
    keys = {}
    for name, label in (("submit_hmac_key_file", "提交密钥"), ("callback_hmac_key_file", "回传密钥")):
        try:
            keys[name] = read_secret(core.get(name) or "", label)
            if len(keys[name]) < 32:
                problems.append(f"{label}至少 32 个字符")
        except ConfigError as exc:
            problems.append(str(exc))
    if keys.get("submit_hmac_key_file") and keys["submit_hmac_key_file"] == keys.get("callback_hmac_key_file"):
        problems.append("提交密钥与回传密钥必须是两把不同的密钥")
    skew = data.get("max_clock_skew_seconds", 300)
    if not isinstance(skew, int) or not 30 <= skew <= MAX_SKEW:
        problems.append("max_clock_skew_seconds 必须是 30 到 900 的整数")
    channels = {}
    for name, required in (("wecom", ("bot_id", "secret_file")), ("feishu", ("app_id", "app_secret_file"))):
        raw = data.get(name)
        if raw is None:
            continue
        if not isinstance(raw, dict) or any(not raw.get(field) for field in required):
            problems.append(f"{name}：需要 {' 与 '.join(required)}")
            continue
        try:
            secret = read_secret(raw[required[1]], f"{name} 密钥")
            channels[name] = {required[0]: str(raw[required[0]]), "secret": secret,
                              **({extra: raw[extra] for extra in ("ws_url", "domain") if raw.get(extra)})}
        except ConfigError as exc:
            problems.append(str(exc))
    if problems or internal is None:
        return None, problems
    config = Config(state_path=state_path, internal=internal, core_callback_url=callback_url, core_ca=core["ca"],
                    core_client_cert=core.get("client_cert"), core_client_key=core.get("client_key"),
                    submit_key=keys["submit_hmac_key_file"], callback_key=keys["callback_hmac_key_file"], public=public,
                    wecom=channels.get("wecom"), feishu=channels.get("feishu"), allow_insecure=allow_insecure, skew=skew)
    return config, []
