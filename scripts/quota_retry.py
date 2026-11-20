#!/usr/bin/env python3
"""Local, persistent OpenCode V2 quota watchdog (not a native schedule)."""

import argparse
import contextlib
import datetime
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import time
from urllib.parse import urlencode


WAIT_SECONDS = 18000
PROMPT = ('此前任务因用量限制暂停，现已等待5小时。继续该任务，先检查已有文件与工作区，'
          '不重复覆盖，不改模型；结束报告主会话。')
SOL = ('openai', 'gpt-6.1-sol')
CODES = {'subscription_sharing_usage_limit_exceeded', 'insufficient_quota', 'usage_limit_reached'}


def model_key(info):
    model = info.get('model') or {}
    return model.get('providerID'), model.get('id')


def seconds(value):
    # V2 timestamps are milliseconds, including small synthetic test timestamps.
    if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value):
        return value / 1000
    return None


def quota_error(message):
    if message.get('type') != 'assistant':
        return False
    error = message.get('error')
    if not isinstance(error, dict) or not all(isinstance(error.get(k), str) for k in ('type', 'message')):
        return False
    # Require a provider error AND an exact machine-readable quota code.
    # The local V2 service reports OpenAI stream quota failures as
    # provider.invalid-request, even with HTTP status 200. A 429 alone is not
    # quota exhaustion. Never scan prose, content, tool output or network errors.
    if error['type'] not in {'provider.invalid-request', 'provider.rate-limit'}:
        return False
    response = error.get('response')
    if not isinstance(response, dict) or not isinstance(response.get('body'), str):
        return False
    try:
        body = json.loads(response['body'])
    except (ValueError, TypeError):
        return False
    if not isinstance(body, dict) or not isinstance(body.get('error'), dict):
        return False
    provider = body['error']
    return any(isinstance(provider.get(key), str) and provider[key] in CODES
               for key in ('code', 'type'))


class API:
    def request(self, method, path, body=None):
        args = ['opencode', 'api', method, path]
        if body is not None:
            args += ['--data', json.dumps(body, ensure_ascii=False)]
        result = subprocess.run(args, capture_output=True, text=True, timeout=20)
        if result.returncode:
            raise RuntimeError('API request failed')
        data = json.loads(result.stdout)
        if not isinstance(data, dict) or 'error' in data or '_tag' in data:
            raise ValueError('invalid API response')
        return data


def private_file(path):
    """Create only missing private directories; reject symlinks in every component.

    Never chmod an existing user directory. Caller closes the returned descriptor.
    """
    path = Path(os.path.abspath(path))
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parent.parts[1:]:
            try:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                os.mkdir(part, 0o700, dir_fd=fd)
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError('private parent directory required')
        result = os.open(path.name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                         0o600, dir_fd=fd)
        info = os.fstat(result)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            os.close(result)
            raise ValueError('private regular file required')
        return result
    finally:
        os.close(fd)


def open_db(path):
    fd = private_file(path)
    try:
        db = sqlite3.connect(path, timeout=30, isolation_level=None)
        if os.fstat(fd).st_ino != os.stat(path, follow_symlinks=False).st_ino:
            db.close()
            raise ValueError('database changed')
        db.row_factory = sqlite3.Row
        return db
    finally:
        os.close(fd)


@contextlib.contextmanager
def transaction(db):
    db.execute('BEGIN IMMEDIATE')
    try:
        yield
        db.execute('COMMIT')
    except BaseException:
        db.execute('ROLLBACK')
        raise


class Watchdog:
    def __init__(self, db, parent, api, now=time.time, since=None):
        if not re.fullmatch(r'ses_[A-Za-z0-9]+', parent):
            raise ValueError('invalid parent')
        if since is not None and (not math.isfinite(since) or since < 0 or since > now()):
            raise ValueError('invalid initial event cutoff')
        self.db, self.parent, self.api, self.now = db, parent, api, now
        db.execute('CREATE TABLE IF NOT EXISTS control (singleton INTEGER PRIMARY KEY CHECK(singleton=1), '
                   'parent TEXT NOT NULL, armed_at REAL NOT NULL, enabled INTEGER NOT NULL, scope TEXT)')
        db.execute('CREATE TABLE IF NOT EXISTS retries (session TEXT, error_id TEXT, '
                   'occurred REAL NOT NULL, deadline REAL NOT NULL, model TEXT NOT NULL, '
                   'message_id TEXT NOT NULL, state TEXT NOT NULL, PRIMARY KEY(session,error_id))')
        db.execute('CREATE TABLE IF NOT EXISTS notices (id INTEGER PRIMARY KEY, text TEXT NOT NULL, state TEXT NOT NULL)')
        with transaction(db):
            db.execute('INSERT OR IGNORE INTO control VALUES (1,?,?,1,NULL)',
                       (parent, now() if since is None else since))
            if self.control()['parent'] != parent:
                raise ValueError('state belongs to another parent')
            if since is not None and self.control()['armed_at'] != since:
                raise ValueError('existing state has a different event cutoff')

    def control(self):
        return self.db.execute('SELECT * FROM control').fetchone()

    def notice(self, text):
        self.db.execute("INSERT INTO notices(text,state) VALUES (?,'queued')", (text,))

    def cancel(self):
        # The same write transaction serializes cancel against prompt admission.
        with transaction(self.db):
            self.db.execute('UPDATE control SET enabled=0')
            self.db.execute("UPDATE retries SET state='cancelled' WHERE state='pending'")
            self.notice('用量重试监视已禁用，所有待重试已终止；已提交或结果未知的请求不撤回。')

    def recover(self):
        with transaction(self.db):
            changed = self.db.execute("UPDATE retries SET state='unknown' WHERE state='submitting'").rowcount
            if changed:
                self.notice('上次重试提交中断，结果未知；已终止自动重放，请在 OpenCode 核对。')

    def get(self, sid):
        data = self.api.request('get', '/api/session/' + sid)['data']
        if not isinstance(data, dict) or data.get('id') != sid:
            raise ValueError('invalid session')
        return data

    def latest(self, sid, kind):
        result = self.api.request('get', '/api/session/' + sid + '/message?' + urlencode(
            {'type': kind, 'limit': 1, 'order': 'desc'}))
        if not isinstance(result.get('data'), list):
            raise ValueError('invalid messages')
        return result['data'][0] if result['data'] else {}

    def scope(self, info):
        return json.dumps([info['projectID'], info['location']['directory']], separators=(',', ':'))

    def discover(self):
        parent = self.get(self.parent)
        scope = self.scope(parent)
        with transaction(self.db):
            saved = self.control()['scope']
            if saved is not None and saved != scope:
                raise ValueError('parent moved outside bound scope')
            self.db.execute('UPDATE control SET scope=?', (scope,))
        found = {self.parent: parent}
        cursor, seen = None, set()
        while True:
            query = {'parentID': self.parent, 'limit': 100}
            query.update({'cursor': cursor} if cursor else {'order': 'desc'})
            page = self.api.request('get', '/api/session?' + urlencode(query))
            if not isinstance(page.get('data'), list) or not isinstance(page.get('cursor'), dict):
                raise ValueError('invalid sessions page')
            for info in page['data']:
                if (info.get('parentID') == self.parent and self.scope(info) == scope
                        and model_key(info) == SOL):
                    found[info['id']] = info
            cursor = page['cursor'].get('next')
            if not cursor or not page['data']:
                break
            if not isinstance(cursor, str) or cursor in seen:
                raise ValueError('invalid pagination cursor')
            seen.add(cursor)
        return found

    def record(self, sid, info):
        if info.get('outcome') != 'failed' or model_key(info) != SOL:
            return
        message = self.latest(sid, 'assistant')
        if (not quota_error(message) or model_key(message) != SOL
                or message.get('model') != info.get('model')
                or not isinstance(message.get('id'), str)):
            return
        stamp = message.get('time', {})
        occurred = seconds(stamp.get('completed'))
        if occurred is None:
            occurred = seconds(info.get('time', {}).get('idle'))
        if occurred is None:
            return  # An unknown event time cannot establish a five-hour deadline.
        if occurred < self.control()['armed_at']:
            return
        error_id = message['id']
        msgid = 'msg_' + hashlib.sha256((self.parent + ':' + sid + ':' + error_id).encode()).hexdigest()[:26]
        with transaction(self.db):
            if not self.control()['enabled']:
                return
            inserted = self.db.execute('INSERT OR IGNORE INTO retries VALUES (?,?,?,?,?,?,?)',
                                      (sid, error_id, occurred, occurred + WAIT_SECONDS,
                                       json.dumps(info['model'], sort_keys=True), msgid, 'pending')).rowcount
            if inserted:
                deadline = datetime.datetime.fromtimestamp(occurred + WAIT_SECONDS, datetime.timezone.utc).isoformat()
                self.notice('检测到用量限制，已安排5小时后重试；到期时间（UTC）：' + deadline)

    def stop(self, row, reason):
        self.db.execute("UPDATE retries SET state='cancelled' WHERE session=? AND error_id=?",
                        (row['session'], row['error_id']))
        self.notice('用量重试已终止：' + reason)

    def process(self, row):
        sid = row['session']
        info = self.get(sid)
        message = self.latest(sid, 'assistant')
        user = self.latest(sid, 'user')
        active = self.api.request('get', '/api/session/active')['data']
        inbox = self.api.request('get', '/api/session/' + sid + '/inbox')['data']
        if not isinstance(active, dict) or not isinstance(inbox, list):
            raise ValueError('invalid activity response')
        with transaction(self.db):
            if not self.control()['enabled']:
                return
            if self.db.execute('SELECT state FROM retries WHERE session=? AND error_id=?',
                               (sid, row['error_id'])).fetchone()['state'] != 'pending':
                return
            if (self.scope(info) != self.control()['scope'] or
                    (sid != self.parent and info.get('parentID') != self.parent)):
                self.stop(row, '会话已离开绑定范围。')
                return
            if (info.get('model') != json.loads(row['model']) or model_key(info) != SOL
                    or message.get('model') != info.get('model')):
                self.stop(row, '目标模型已改变，不自动切换模型。')
                return
            user_time = seconds(user.get('time', {}).get('created'))
            if (sid in active or inbox or info.get('time', {}).get('archived') is not None
                    or info.get('revert') or info.get('outcome') != 'failed' or
                    message.get('id') != row['error_id'] or not quota_error(message) or
                    (user and (user.get('type') != 'user' or user_time is None)) or
                    (user_time is not None and user_time >= row['occurred'])):
                self.stop(row, '会话已有新输入、已恢复或正在执行。')
                return
            if self.now() < row['deadline']:
                return
            self.db.execute("UPDATE retries SET state='submitting' WHERE session=? AND error_id=?",
                            (sid, row['error_id']))
        # Persist intent before external effects. Cancellation and POST are serialized
        # by a second transaction, with a fresh enabled check before admission.
        with transaction(self.db):
            if not self.control()['enabled']:
                self.stop(row, '监视已取消。')
                return
            try:
                result = self.api.request('post', '/api/session/' + sid + '/prompt',
                                          {'id': row['message_id'], 'text': PROMPT,
                                           'delivery': 'queue', 'resume': True})
                state = 'submitted' if result.get('data', {}).get('id') == row['message_id'] else 'unknown'
            except Exception:
                state = 'unknown'
            self.db.execute('UPDATE retries SET state=? WHERE session=? AND error_id=?',
                            (state, sid, row['error_id']))
            self.notice('5小时已到，重试输入已确认提交。' if state == 'submitted' else
                        '重试提交结果未知，已终止自动重放；请在 OpenCode 核对。')

    def tick(self):
        if not self.control()['enabled']:
            return False
        for sid, info in self.discover().items():
            self.record(sid, info)
        for row in self.db.execute("SELECT * FROM retries WHERE state='pending'").fetchall():
            self.process(row)
        return bool(self.control()['enabled'])

    def status(self):
        return {'enabled': bool(self.control()['enabled']), 'armed_at': self.control()['armed_at'],
                'parent': self.parent, 'retries': [
                    {**dict(row), 'remaining_seconds': max(0, math.ceil(row['deadline'] - self.now()))}
                    for row in self.db.execute('SELECT session,error_id,message_id,state,deadline FROM retries')]}

    def flush_notices(self, path):
        if not path:
            return
        other = open_db(path)
        other.close()
        self.db.execute('ATTACH DATABASE ? AS notify', (path,))
        try:
            with transaction(self.db):
                self.db.execute('CREATE TABLE IF NOT EXISTS notify.notices '
                                '(id INTEGER PRIMARY KEY,text TEXT NOT NULL,state TEXT NOT NULL)')
                self.db.execute("INSERT INTO notify.notices(text,state) SELECT text,'queued' FROM main.notices WHERE state='queued'")
                self.db.execute("UPDATE main.notices SET state='forwarded' WHERE state='queued'")
        finally:
            self.db.execute('DETACH DATABASE notify')


def external_path(value):
    path = Path(os.path.abspath(value))
    root = Path(__file__).resolve().parents[1]
    if path.is_relative_to(root):
        raise ValueError('state must be outside repository')
    return str(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state', required=True)
    parser.add_argument('--parent', required=True)
    parser.add_argument('--notify-db')
    parser.add_argument('--poll', type=float, default=60)
    parser.add_argument('--since', type=float, help='initial event cutoff (Unix seconds); '
                        'omit to monitor new failures only; persisted and immutable')
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--watch', action='store_true')
    action.add_argument('--status', action='store_true')
    action.add_argument('--cancel', action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if not math.isfinite(args.poll) or args.poll < 1:
            raise ValueError('invalid polling interval')
        if args.since is not None and not args.watch:
            raise ValueError('--since requires --watch')
        path = external_path(args.state)
        notify = external_path(args.notify_db) if args.notify_db else None
        if notify == path:
            raise ValueError('notification database must be separate')
        if not args.watch and not Path(path).exists():
            raise ValueError('state does not exist; monitor has not been armed')
        with contextlib.ExitStack() as stack:
            if args.watch:
                lock = stack.enter_context(os.fdopen(private_file(path + '.lock'), 'r+'))
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            db = open_db(path)
            stack.callback(db.close)
            watcher = Watchdog(db, args.parent, API(), since=args.since)
            if args.status:
                print(json.dumps(watcher.status(), ensure_ascii=False))
            elif args.cancel:
                watcher.cancel()
                watcher.flush_notices(notify)
                print('监视已禁用，待重试已取消。')
            else:
                watcher.recover()
                while watcher.control()['enabled']:
                    try:
                        watcher.tick()
                        watcher.flush_notices(notify)
                    except Exception as exc:
                        print(type(exc).__name__, flush=True)
                    # Check cancellation every second, without polling the API or notifying.
                    until = time.monotonic() + args.poll
                    while watcher.control()['enabled'] and time.monotonic() < until:
                        time.sleep(min(1, max(0, until - time.monotonic())))
    except Exception as exc:
        print(type(exc).__name__, flush=True)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
