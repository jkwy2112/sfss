"""命令行入口：

    python -m sfss_approval_connector --config /etc/sfss-approval-connector/config.json check      检查配置并打印摘要
    python -m sfss_approval_connector --config ... run                                             运行（阻塞）
    python -m sfss_approval_connector --config ... send-test --channel wecom --address <userid>    发一条测试消息

连接器只出一个进程：内部接口与处理页两个监听线程、每个 IM 渠道一个长连接线程、一个投递与回传的调度线程。
日志只写到标准输出，不记录令牌与秘密。
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Optional

from . import config as configuration
from . import server
from .channels.feishu import FeishuChannel
from .channels.wecom import WeComChannel
from .core_client import CoreClient
from .service import Connector
from .store import Store

DISPATCH_INTERVAL_SECONDS = 1.0
CLEANUP_INTERVAL_SECONDS = 600


def log(message: str) -> None:
    print(time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()) + " " + message, flush=True)


def make_channel(name: str, settings: dict):
    if name == "wecom":
        return WeComChannel(settings["bot_id"], settings["secret"], settings.get("ws_url") or "wss://openws.work.weixin.qq.com",
                            logger=log)
    if name == "feishu":
        return FeishuChannel(settings["app_id"], settings["secret"], settings.get("domain") or "https://open.feishu.cn", logger=log)
    raise ValueError(name)


def build(app_config: configuration.Config) -> tuple:
    """按配置组装：状态库、回传客户端、连接器、各渠道。"""
    store = Store(app_config.state_path)
    core = CoreClient(app_config.core_callback_url, app_config.core_ca, app_config.core_client_cert,
                      app_config.core_client_key, app_config.callback_key, allow_insecure=app_config.allow_insecure)
    connector = Connector(store, core, submit_key=app_config.submit_key, skew=app_config.skew)
    channels = {}
    for name, settings in (("wecom", app_config.wecom), ("feishu", app_config.feishu)):
        if settings:
            channel = make_channel(name, settings)
            channels[name] = channel
            connector.channels[name] = channel
            connector.replies[name] = channel.send_text
    return store, core, connector, channels


def run(app_config: configuration.Config) -> int:
    store, _core, connector, channels = build(app_config)
    internal = app_config.internal
    internal_server = server.listen(
        internal.host, internal.port, server.InternalHandler, cert=internal.cert, key=internal.key, client_ca=internal.client_ca,
        connector=connector, logger=log, health=lambda: {"channels": {name: channel.status() for name, channel in channels.items()}})
    server.serve(internal_server, log, "internal")
    log(f"internal API listening on {internal.host}:{internal.port} ({'mTLS' if internal.client_ca else 'TLS' if internal.cert else 'INSECURE'})")
    if app_config.public:
        public = app_config.public
        limiter = server.RateLimit()
        public_server = server.listen(public.host, public.port, server.PublicHandler, cert=public.cert, key=public.key,
                                      connector=connector, allow=limiter.allow, extra_headers=server.PUBLIC_HEADERS)
        server.serve(public_server, log, "public")
        log(f"decision page listening on {public.host}:{public.port} (public URL {public.url})")
    for name, channel in channels.items():
        threading.Thread(target=channel.start, args=(connector,), name=f"channel-{name}", daemon=True).start()
        log(f"channel {name}: connecting")
    stop = threading.Event()

    def terminate(_signum, _frame):
        stop.set()
    for number in (signal.SIGINT, signal.SIGTERM):
        signal.signal(number, terminate)
    last_cleanup = 0.0
    heartbeat = Path(app_config.state_path).with_name("heartbeat")      # 调度线程每次循环都碰一下：容器健康检查看它的修改时间
    while not stop.is_set():
        try:
            connector.deliver_pending()
            connector.flush()
            heartbeat.touch()
            if time.monotonic() - last_cleanup > CLEANUP_INTERVAL_SECONDS:
                store.cleanup(7 * 86400)
                last_cleanup = time.monotonic()
        except Exception as exc:                                  # 调度出错不能让进程退出：记下来，下一轮再来
            log(f"dispatcher error: {type(exc).__name__}: {exc}")
        stop.wait(DISPATCH_INTERVAL_SECONDS)
    log("stopping")
    for channel in channels.values():
        channel.stop()
    internal_server.shutdown()
    store.close()
    return 0


def send_test(app_config: configuration.Config, channel_name: str, address: str) -> int:
    """向一个账号发一条测试消息：在真实租户上验证渠道配置（等到平台的应答或超时）。"""
    if channel_name == "feishu":
        if not app_config.feishu:
            print("没有配置飞书渠道", file=sys.stderr)
            return 2
        channel = make_channel("feishu", app_config.feishu)
        lark = channel._lark()
        channel._client = (lark.Client.builder().app_id(channel.app_id).app_secret(channel.app_secret)
                           .domain(channel.domain).build())
    else:
        if not app_config.wecom:
            print("没有配置企业微信渠道", file=sys.stderr)
            return 2
        channel = make_channel("wecom", app_config.wecom)
    failure = {}

    class Sink:                                                   # 只为收发测试消息：不对接任何业务
        store = Store(os.path.join(os.path.dirname(app_config.state_path), "send-test.db"))

        def card_decision(self, *_args, **_kwargs):
            return False, "测试消息不处理审批"

        def handle_text(self, *_args, **_kwargs):
            return "这是测试消息，不处理审批。"

    if channel_name == "wecom":
        def worker():
            try:
                channel.start(Sink())
            except Exception as exc:
                failure["error"] = f"{type(exc).__name__}: {exc}"
        threading.Thread(target=worker, daemon=True).start()
        deadline = time.monotonic() + 25
        while not channel._connected.is_set() and not failure and time.monotonic() < deadline:
            time.sleep(0.1)
        if failure or not channel._connected.is_set():
            print("连不上企业微信长连接：" + failure.get("error", "订阅超时"), file=sys.stderr)
            channel.stop()
            return 1
    text = "SFSS 审批连接器测试消息：收到这条说明配置正确。"
    try:
        if channel_name == "feishu":
            channel.send_text(address, "open_id" if address.startswith("ou_") else "email", text)
        else:
            channel.send_text(address, "userid", text)
    except Exception as exc:
        print(f"发送失败：{type(exc).__name__}: {exc}", file=sys.stderr)
        result = 1
    else:
        print("已发送")
        result = 0
    finally:
        channel.stop()
    return result


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(prog="sfss-approval-connector", description="SFSS 审批连接器：只出网的审批通知与决定回传")
    parser.add_argument("--config", default=os.environ.get("SFSS_CONNECTOR_CONFIG", ""), help="配置文件路径")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check", help="检查配置并打印摘要（不含秘密）")
    commands.add_parser("run", help="运行")
    test = commands.add_parser("send-test", help="向一个账号发一条测试消息")
    test.add_argument("--channel", required=True, choices=("wecom", "feishu"))
    test.add_argument("--address", required=True, help="企业微信 userid 或飞书 open_id / 邮箱")
    args = parser.parse_args(argv)
    if not args.config:
        parser.error("--config 是必需的（或设置环境变量 SFSS_CONNECTOR_CONFIG）")
    try:
        app_config = configuration.load(args.config)
    except (configuration.ConfigError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.command == "check":
        print(json.dumps(app_config.describe(), ensure_ascii=False, indent=2))
        return 0
    if args.command == "send-test":
        return send_test(app_config, args.channel, args.address)
    return run(app_config)


if __name__ == "__main__":
    sys.exit(main())
