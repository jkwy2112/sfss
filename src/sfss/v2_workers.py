#!/usr/bin/env python3
"""V2 扫描/释放 Worker 启动器：有界循环调用仓储层 run_once()。

装配（docs/V2_INGRESS.md）：
    SFSS_V2_DATABASE_URL + SFSS_V2_STORAGE_ROOT
    扫描 Worker 另需 SFSS_V2_SCANNER_MODULE——部署方评审过的适配器模块，
    暴露 SCANNERS: dict[name, callable(stream) -> {status, detail}]。
    扫描适配器必须自带运行时上限（契约：受信、同步、有界）。

失败关闭：
- 生产禁止 mock 扫描器；未配置扫描适配器模块即拒绝启动；
- 停写友好：SIGTERM/SIGINT 完成当前 run_once 后退出；
- 单次执行结果与异常不外泄数据库诊断。
"""
from __future__ import annotations

import argparse
import importlib
import os
import signal
import sys
import time
from pathlib import Path

KINDS = ("scan", "release")


def build_scanners(module_name: str, environment: str) -> dict:
    """加载部署方扫描适配器模块；开发环境允许显式 mock。"""
    if module_name == "mock":
        if environment == "production":
            raise ValueError("mock scanners are not allowed in production")
        def mock(stream):
            read = 0
            while True:
                block = stream.read(1024 * 1024)
                if not block:
                    break
                read += len(block)
            return {"status": "clean", "detail": f"development mock, {read} bytes"}
        return {"mock": mock}
    if not module_name:
        raise ValueError("SFSS_V2_SCANNER_MODULE is required for the scan worker")
    module = importlib.import_module(module_name)
    scanners = getattr(module, "SCANNERS", None)
    if not isinstance(scanners, dict) or not scanners:
        raise ValueError("scanner module must expose a non-empty SCANNERS dict")
    for name, adapter in scanners.items():
        if not isinstance(name, str) or not 1 <= len(name) <= 255 or not callable(adapter):
            raise ValueError("scanner module exposes an invalid adapter entry")
    return dict(scanners)


def build_worker(kind: str, database_url: str, storage_root: Path, environment: str):
    try:
        import psycopg
    except ImportError:
        raise ValueError("psycopg is required for V2 workers (install sfss[v2])") from None
    from .pg_release_worker import ReleaseWorker
    from .pg_scan_worker import ScanWorker
    from .v2_storage import LocalBlobStore

    def connect():
        return psycopg.connect(database_url)

    storage = LocalBlobStore(storage_root)
    if kind == "release":
        return ReleaseWorker(connect, storage)
    scanners = build_scanners(os.getenv("SFSS_V2_SCANNER_MODULE", "").strip(), environment)
    return ScanWorker(connect, storage, scanners)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="SFSS V2 worker (scan/release)")
    parser.add_argument("kind", choices=KINDS)
    parser.add_argument("--once", action="store_true", help="run a single pass and exit")
    parser.add_argument("--interval", type=float, default=5.0,
                        help="seconds between idle passes (1-3600)")
    args = parser.parse_args(argv)

    environment = os.getenv("SFSS_ENVIRONMENT", "development").lower().strip()
    database_url = os.getenv("SFSS_V2_DATABASE_URL", "").strip()
    storage_root = os.getenv("SFSS_V2_STORAGE_ROOT", "").strip()
    if not database_url or not storage_root:
        print("worker refused: SFSS_V2_DATABASE_URL and SFSS_V2_STORAGE_ROOT are required",
              file=sys.stderr)
        return 2
    if not 1.0 <= args.interval <= 3600.0:
        print("worker refused: --interval must be between 1 and 3600 seconds", file=sys.stderr)
        return 2
    try:
        worker = build_worker(args.kind, database_url, Path(storage_root), environment)
    except ValueError as exc:
        print(f"worker refused: {exc}", file=sys.stderr)
        return 2

    stopping = {"flag": False}

    def stop(_signum, _frame):
        stopping["flag"] = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    while True:
        try:
            result = worker.run_once()
        except Exception as exc:  # 仓储层已收敛异常；此处只保证循环不崩溃
            print(f"worker pass error: {type(exc).__name__}", file=sys.stderr)
            result = None
        if args.once or stopping["flag"]:
            return 0
        if result is None:
            time.sleep(args.interval)


if __name__ == "__main__":
    raise SystemExit(main())
