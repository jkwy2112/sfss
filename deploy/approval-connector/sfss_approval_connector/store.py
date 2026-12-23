"""连接器的本地状态（SQLite）：登记的通知、待回传的决定与绑定码、等申请人补写的驳回原因、见过的 IM 事件。

数据库放在连接器自己的私有目录（0600）。里面没有文件内容，只有通知的文字与一次性令牌；
令牌在申请处理完或过期后随通知一起作废（cleanup）。
"""
from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path
from typing import Dict, Iterable, List, Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS notices (
  token TEXT PRIMARY KEY,
  idempotency_key TEXT NOT NULL UNIQUE,
  channel TEXT NOT NULL,
  address TEXT NOT NULL,
  address_type TEXT NOT NULL,
  kind TEXT NOT NULL,
  decision INTEGER NOT NULL,
  title TEXT NOT NULL,
  lines TEXT NOT NULL,
  reference TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  card_id TEXT NOT NULL DEFAULT '',
  message_id TEXT NOT NULL DEFAULT '',
  delivered_at INTEGER NOT NULL DEFAULT 0,
  delivery_attempts INTEGER NOT NULL DEFAULT 0,
  delivery_error TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL DEFAULT 'registered'
);
CREATE INDEX IF NOT EXISTS notices_card_idx ON notices(card_id);
CREATE INDEX IF NOT EXISTS notices_address_idx ON notices(channel, address);
CREATE TABLE IF NOT EXISTS decisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id TEXT NOT NULL UNIQUE,
  token TEXT NOT NULL,
  decision TEXT NOT NULL,
  comment TEXT NOT NULL,
  channel TEXT NOT NULL,
  actor TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL DEFAULT 'pending',
  response TEXT NOT NULL DEFAULT '',
  last_error TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS bindings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id TEXT NOT NULL UNIQUE,
  code TEXT NOT NULL,
  channel TEXT NOT NULL,
  address TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL DEFAULT 'pending',
  response TEXT NOT NULL DEFAULT '',
  last_error TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS pending_rejections (
  channel TEXT NOT NULL,
  address TEXT NOT NULL,
  token TEXT NOT NULL,
  card_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY(channel, address)
);
CREATE TABLE IF NOT EXISTS seen_events (
  event_id TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS nonces (
  nonce TEXT PRIMARY KEY,
  payload_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
"""


class Store:
    def __init__(self, path, clock=time.time):
        self.path = Path(path)
        self.clock = clock
        self._lock = threading.RLock()
        self.memory = str(path) == ":memory:"            # 只给测试用：正式运行一律落盘
        if not self.memory:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._db = sqlite3.connect(str(self.path), check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        if not self.memory:
            self.path.chmod(0o600)
        with self._lock:
            self._db.executescript("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;" + SCHEMA)

    def close(self):
        with self._lock:
            self._db.close()

    def execute(self, sql: str, args=()) -> int:
        with self._lock:
            cursor = self._db.execute(sql, args)
            return cursor.rowcount

    def one(self, sql: str, args=()) -> Optional[Dict]:
        with self._lock:
            row = self._db.execute(sql, args).fetchone()
            return dict(row) if row else None

    def all(self, sql: str, args=()) -> List[Dict]:
        with self._lock:
            return [dict(row) for row in self._db.execute(sql, args).fetchall()]

    def transaction(self, statements: Iterable):
        """statements 是 (sql, args) 序列，整体提交；任何一条失败整体回滚。"""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                counts = [self._db.execute(sql, args).rowcount for sql, args in statements]
            except Exception:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")
            return counts

    # ---- 防重放 ----
    def remember_nonce(self, nonce: str, payload_hash: str, ttl: int) -> bool:
        """第一次见到这个随机串返回 True；同一个随机串配同样的内容也算 True（幂等重试）；换过内容返回 False。"""
        now = int(self.clock())
        with self._lock:
            row = self._db.execute("SELECT payload_hash FROM nonces WHERE nonce=?", (nonce,)).fetchone()
            if row:
                return row["payload_hash"] == payload_hash
            self._db.execute("INSERT INTO nonces(nonce,payload_hash,expires_at) VALUES(?,?,?)", (nonce, payload_hash, now + ttl))
            return True

    def seen_event(self, event_id: str, ttl: int = 7 * 86400) -> bool:
        """IM 平台会重复推送同一个事件：第一次见到返回 True，之后返回 False。"""
        with self._lock:
            cursor = self._db.execute("INSERT OR IGNORE INTO seen_events(event_id,created_at) VALUES(?,?)",
                                      (event_id, int(self.clock())))
            return cursor.rowcount == 1

    def cleanup(self, older_than: int) -> None:
        with self._lock:
            now = int(self.clock())
            self._db.execute("DELETE FROM nonces WHERE expires_at<?", (now,))
            self._db.execute("DELETE FROM seen_events WHERE created_at<?", (now - older_than,))
            self._db.execute("DELETE FROM pending_rejections WHERE expires_at<?", (now,))
            # 处理完、过期超过一天的决定与绑定记录只留状态，不再带令牌
            self._db.execute("UPDATE notices SET state='closed', lines='[]' WHERE state IN ('decided','failed') "
                             "AND expires_at>0 AND expires_at<?", (now - 86400,))
            # 过了审批时限、还没处理的通知同样作废（令牌随通知一起失效，正文不再保留）
            self._db.execute("UPDATE notices SET state='closed', lines='[]' WHERE state IN ('registered','delivered') "
                             "AND expires_at>0 AND expires_at<?", (now,))
