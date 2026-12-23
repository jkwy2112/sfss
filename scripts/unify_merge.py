#!/usr/bin/env python3
"""SFSS 双系统合并工具（P2）：inbound + outbound 两套 SQLite → 一套 bidirectional 数据库。

按 docs/MULTI_ZONE_ARCHITECTURE.md「旧数据迁移」执行显式映射，全程失败关闭：
- 停写：两个来源库不得有活跃会话或未合并 WAL，目标库必须不存在；
- 纯度：inbound 库不得含外发方向记录，outbound 库不得含传入方向记录；
- 冲突：同名用户/同名配置取值不一致时中止，由运维离线裁决，绝不静默合并；
- 审计：迁移前校验两侧审计链并记录锚点（事件数+链头摘要）；outbound 审计
  事件以偏移 id 追加并重算链（链内容含 id），原始锚点写入迁移标记事件，
  合并后目标库审计链必须自校验通过。

用法：
  python3 scripts/unify_merge.py --inbound /srv/sfss-inbound/sfss.db \
      --outbound /srv/sfss-outbound/sfss.db --target /srv/sfss/sfss.db \
      --backup-dir /backup/pre-merge [--dry-run]
"""
from __future__ import annotations

import argparse
import gc
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sfss.db import Store  # noqa: E402


class MergeRefused(RuntimeError):
    """任何前置条件不满足：立即中止，不做部分合并。"""


USER_TABLES = {"users": ("username",), "local_accounts": ("username",)}
DIRECTION_TABLES = ("upload_sessions", "upload_parts", "scan_jobs", "service_tokens")
INBOUND_ONLY_TABLES = ("objects",)
OUTBOUND_ONLY_TABLES = ("outbound_transfers", "outbound_policy",
                        "approval_callback_events", "integration_nonces")


def refuse_if(condition: bool, message: str) -> None:
    if condition:
        raise MergeRefused(message)


def open_store(path: Path) -> Store:
    refuse_if(not path.is_file(), f"source database not found: {path}")
    return Store(path)


def precheck_stopped(path: Path) -> None:
    # 停写判据：未合并的 WAL 内容。(-shm 只反映曾有连接存在，恢复语义由 SQLite 保证。)
    sidecar = path.with_name(path.name + "-wal")
    refuse_if(sidecar.exists() and sidecar.stat().st_size > 0,
              f"{sidecar.name} is non-empty: stop the system and checkpoint before merging")


def anchor(store: Store, label: str) -> dict:
    try:
        result = store.verify_audit_chain()
    except RuntimeError as exc:
        raise MergeRefused(f"{label} audit chain does not verify: {exc}") from None
    return {"events": result["events"], "head": result["head"]}


def fetch_one(store: Store, sql: str, args=()):
    return store.one(sql, args)


def count(store: Store, sql: str, args=()) -> int:
    row = store.one(sql, args)
    return int(row[list(row)[0]]) if row else 0


def precheck_direction_purity(inbound: Store, outbound: Store) -> None:
    problems = []
    checks = (
        (inbound, "inbound", "SELECT COUNT(*) AS n FROM outbound_transfers", "outbound transfers"),
        (inbound, "inbound", "SELECT COUNT(*) AS n FROM upload_sessions WHERE direction='outbound'", "outbound upload sessions"),
        (inbound, "inbound", "SELECT COUNT(*) AS n FROM scan_jobs WHERE kind='scan_outbound'", "outbound scan jobs"),
        (inbound, "inbound", "SELECT COUNT(*) AS n FROM service_tokens WHERE permissions LIKE '%outbound_%'", "outbound service tokens"),
        (inbound, "inbound", "SELECT COUNT(*) AS n FROM approval_callback_events", "approval callbacks"),
        (outbound, "outbound", "SELECT COUNT(*) AS n FROM objects", "inbound objects"),
        (outbound, "outbound", "SELECT COUNT(*) AS n FROM upload_sessions WHERE direction='inbound'", "inbound upload sessions"),
        (outbound, "outbound", "SELECT COUNT(*) AS n FROM scan_jobs WHERE kind='scan_object'", "inbound scan jobs"),
        (outbound, "outbound", "SELECT COUNT(*) AS n FROM service_tokens WHERE permissions LIKE '%inbound_%'", "inbound service tokens"),
    )
    for store, label, sql, what in checks:
        if count(store, sql):
            problems.append(f"{label} database still contains {what}")
    for store, label in ((inbound, "inbound"), (outbound, "outbound")):
        active = count(store, "SELECT COUNT(*) AS n FROM auth_sessions")
        refuse_if(active, f"{label} database has {active} session rows: all users must be logged out (停写)")
    if problems:
        raise MergeRefused("direction purity violated: " + "; ".join(problems))


def merge_rows_with_conflicts(target: sqlite3.Connection, attach_a: str, attach_b: str,
                              table: str, keys, label: str) -> int:
    a = target.execute(f"SELECT * FROM {attach_a}.{table}").fetchall()
    b = target.execute(f"SELECT * FROM {attach_b}.{table}").fetchall()
    columns = [description[0] for description in target.execute(
        f"SELECT * FROM {attach_a}.{table} LIMIT 0").description]
    key_index = [columns.index(key) for key in keys]
    rows_b = {tuple(row[i] for i in key_index): dict(zip(columns, row)) for row in b}
    merged, conflicts = {}, []
    for row in a:
        record = dict(zip(columns, row))
        merged[tuple(row[i] for i in key_index)] = record
    for row in b:
        record = dict(zip(columns, row))
        key = tuple(row[i] for i in key_index)
        existing = merged.get(key)
        if existing is None:
            merged[key] = record
        elif existing != record:
            conflicts.append(key)
    refuse_if(conflicts, f"{label}: rows differ on both sides for {conflicts[:5]}; "
                         "resolve offline (identical rows only may be merged)")
    placeholders = ",".join("?" * len(columns))
    names = ",".join(columns)
    for record in merged.values():
        target.execute(f"INSERT INTO main.{table}({names}) VALUES({placeholders})",
                       tuple(record[column] for column in columns))
    return len(merged)


def merge_system_config(target: sqlite3.Connection, attach_a: str, attach_b: str) -> int:
    a = {row["key"]: row["value"] for row in target.execute(
        f"SELECT key,value FROM {attach_a}.system_config").fetchall()}
    b = {row["key"]: row["value"] for row in target.execute(
        f"SELECT key,value FROM {attach_b}.system_config").fetchall()}
    shared = set(a) & set(b)
    conflicts = sorted(key for key in shared if a[key] != b[key])
    refuse_if(conflicts, f"system_config keys differ between systems: {conflicts}; resolve offline")
    return merge_rows_with_conflicts(target, attach_a, attach_b, "system_config", ("key",), "system_config")


def merge_network_policy(target: sqlite3.Connection, attach_a: str, attach_b: str) -> None:
    inbound = target.execute(f"SELECT * FROM {attach_a}.network_policy WHERE id=1").fetchone()
    outbound = target.execute(f"SELECT * FROM {attach_b}.network_policy WHERE id=1").fetchone()
    if inbound is None and outbound is None:
        return
    now = int(time.time())
    inbound_cidrs = inbound["inbound_upload_cidrs"] if inbound else '["127.0.0.1/32","::1/128"]'
    outbound_cidrs = outbound["outbound_upload_cidrs"] if outbound else '["127.0.0.1/32","::1/128"]'
    target.execute("INSERT INTO main.network_policy(id,inbound_upload_cidrs,outbound_upload_cidrs,"
                   "updated_at,updated_by) VALUES(1,?,?,?,'unify_merge')",
                   (inbound_cidrs, outbound_cidrs, now))


def copy_whole_table(target: sqlite3.Connection, attach: str, table: str) -> int:
    columns = [description[0] for description in target.execute(
        f"SELECT * FROM {attach}.{table} LIMIT 0").description]
    names = ",".join(columns)
    placeholders = ",".join("?" * len(columns))
    rows = target.execute(f"SELECT {names} FROM {attach}.{table}").fetchall()
    for row in rows:
        target.execute(f"INSERT INTO main.{table}({names}) VALUES({placeholders})", tuple(row))
    return len(rows)


def append_audit_shifted(target: sqlite3.Connection, attach: str, offset: int) -> tuple:
    """Copy audit rows with shifted ids and recompute the chain (the digest covers the id)."""
    rows = target.execute(f"SELECT * FROM {attach}.audit_events ORDER BY id").fetchall()
    previous = target.execute(
        "SELECT c.event_hash FROM main.audit_events e JOIN main.audit_chain c ON c.event_id=e.id "
        "ORDER BY e.id DESC LIMIT 1").fetchone()
    previous = previous["event_hash"] if previous else ""
    copied = 0
    for row in rows:
        event = dict(row)
        event["id"] = event["id"] + offset
        digest = Store._audit_digest(event, previous)
        target.execute("INSERT INTO main.audit_events(id,timestamp,request_id,actor,action,"
                       "object_id,outcome,source_zone,remote_addr,details) "
                       "VALUES(?,?,?,?,?,?,?,?,?,?)",
                       (event["id"], event["timestamp"], event["request_id"], event["actor"],
                        event["action"], event["object_id"], event["outcome"],
                        event["source_zone"], event["remote_addr"], event["details"]))
        target.execute("INSERT INTO main.audit_chain(event_id,prev_hash,event_hash) VALUES(?,?,?)",
                       (event["id"], previous, digest))
        previous = digest
        copied += 1
    return copied, previous


def write_merge_marker(target: sqlite3.Connection, anchors: dict, counts: dict) -> None:
    previous = target.execute(
        "SELECT c.event_hash FROM main.audit_events e JOIN main.audit_chain c ON c.event_id=e.id "
        "ORDER BY e.id DESC LIMIT 1").fetchone()["event_hash"]
    event = {"id": None, "timestamp": int(time.time()), "request_id": "unify-merge",
             "actor": "unify_merge", "action": "system.merge", "object_id": None,
             "outcome": "success", "source_zone": "blue", "remote_addr": "local",
             "details": json.dumps({"anchors": anchors, "counts": counts},
                                   ensure_ascii=False, sort_keys=True)}
    cursor = target.execute("INSERT INTO main.audit_events(timestamp,request_id,actor,action,"
                            "object_id,outcome,source_zone,remote_addr,details) "
                            "VALUES(?,?,?,?,?,?,?,?,?)",
                            (event["timestamp"], event["request_id"], event["actor"], event["action"],
                             event["object_id"], event["outcome"], event["source_zone"],
                             event["remote_addr"], event["details"]))
    # 摘要必须覆盖真实行 id：先插入取得自增 id，再计算链哈希。
    event["id"] = cursor.lastrowid
    digest = Store._audit_digest(event, previous)
    target.execute("INSERT INTO main.audit_chain(event_id,prev_hash,event_hash) VALUES(?,?,?)",
                   (cursor.lastrowid, previous, digest))


def backup(sources, backup_dir: Path) -> None:
    # 两份生产数据库的完整副本：目录 0700、文件一创建就是 0600。此前按进程掩码创建（0644），主机上任何账号都读得到
    # 红区文件名、审批记录和口令哈希（2026-12 的安全审计）。
    backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    backup_dir.chmod(0o700)
    for source in sources:
        copy = backup_dir / source.name
        refuse_if(copy.exists(), f"backup already exists: {copy}; refusing to overwrite")
        descriptor = os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with open(source, "rb") as original, os.fdopen(descriptor, "wb") as target:
            shutil.copyfileobj(original, target)
        original = hashlib.sha256(source.read_bytes()).hexdigest()
        copied = hashlib.sha256(copy.read_bytes()).hexdigest()
        refuse_if(original != copied, f"backup checksum mismatch for {source.name}")


def run(inbound_path: Path, outbound_path: Path, target_path: Path,
        backup_dir: Path, dry_run: bool) -> dict:
    refuse_if(target_path.exists(), f"target database already exists: {target_path} (fresh merge only)")
    for path in (inbound_path, outbound_path):
        precheck_stopped(path)
        refuse_if(Path(path).resolve() == target_path.resolve(),
                  "target must differ from both sources")
    inbound, outbound = open_store(inbound_path), open_store(outbound_path)
    refuse_if(inbound.schema_version() != outbound.schema_version(),
              "schema versions differ between the two systems; upgrade both first")
    inbound_anchor, outbound_anchor = anchor(inbound, "inbound"), anchor(outbound, "outbound")
    precheck_direction_purity(inbound, outbound)
    inbound_max_audit_id = (inbound.one("SELECT MAX(id) AS n FROM audit_events") or {"n": 0})["n"] or 0
    counts = {"inbound": {}, "outbound": {}}
    for store, label in ((inbound, "inbound"), (outbound, "outbound")):
        for table in USER_TABLES:
            counts[label][table] = count(store, f"SELECT COUNT(*) AS n FROM {table}")
        for table in DIRECTION_TABLES + INBOUND_ONLY_TABLES + OUTBOUND_ONLY_TABLES:
            counts[label][table] = count(store, f"SELECT COUNT(*) AS n FROM {table}")
        counts[label]["audit_events"] = count(store, "SELECT COUNT(*) AS n FROM audit_events")
    if dry_run:
        return {"dry_run": True, "anchors": {"inbound": inbound_anchor, "outbound": outbound_anchor},
                "counts": counts}
    if backup_dir:
        backup((inbound_path, outbound_path), backup_dir)

    # 预检完成后释放对来源库的连接；停写已经验证，合并阶段以 immutable 快照只读附加，
    # 避免与任何残留句柄产生锁竞争。
    del inbound, outbound
    gc.collect()

    Store(target_path)  # initialize fresh schema
    target = sqlite3.connect(f"file:{target_path}", uri=True, timeout=15)
    target.row_factory = sqlite3.Row
    try:
        target.execute("BEGIN")
        target.execute("ATTACH DATABASE ? AS ib", (f"file:{inbound_path}?immutable=1",))
        target.execute("ATTACH DATABASE ? AS ob", (f"file:{outbound_path}?immutable=1",))
        merged_counts = {}
        for table in USER_TABLES:
            merged_counts[table] = merge_rows_with_conflicts(target, "ib", "ob", table,
                                                             USER_TABLES[table], table)
        merged_counts["system_config"] = merge_system_config(target, "ib", "ob")
        merge_network_policy(target, "ib", "ob")
        for table in DIRECTION_TABLES:
            merged_counts[table] = copy_whole_table(target, "ib", table) + \
                                   copy_whole_table(target, "ob", table)
        for table in INBOUND_ONLY_TABLES:
            merged_counts[table] = copy_whole_table(target, "ib", table)
        for table in OUTBOUND_ONLY_TABLES:
            merged_counts[table] = copy_whole_table(target, "ob", table)
        inbound_events, _ = append_audit_shifted(target, "ib", 0)
        outbound_events, _ = append_audit_shifted(target, "ob", int(inbound_max_audit_id))
        merged_counts["audit_events"] = inbound_events + outbound_events
        target.commit()
        target.execute("DETACH DATABASE ib")
        target.execute("DETACH DATABASE ob")
        target.execute("BEGIN")
        write_merge_marker(target, {"inbound": inbound_anchor, "outbound": outbound_anchor},
                           {"rows": merged_counts, "sources": counts})
        target.commit()
    except Exception:
        target.rollback()
        target.close()
        target_path.unlink(missing_ok=True)
        raise
    target.close()
    verify = Store(target_path).verify_audit_chain()
    refuse_if(verify["events"] != inbound_anchor["events"] + outbound_anchor["events"] + 1,
              "merged audit event count does not match both anchors plus the merge marker")
    return {"dry_run": False, "anchors": {"inbound": inbound_anchor, "outbound": outbound_anchor},
            "merged": merged_counts, "target_audit": verify}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="merge two stopped SFSS SQLite systems into one")
    parser.add_argument("--inbound", required=True, type=Path)
    parser.add_argument("--outbound", required=True, type=Path)
    parser.add_argument("--target", required=True, type=Path)
    parser.add_argument("--backup-dir", type=Path, default=None)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    try:
        report = run(args.inbound, args.outbound, args.target, args.backup_dir, args.dry_run)
    except MergeRefused as exc:
        print(f"merge refused: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
