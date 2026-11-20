#!/usr/bin/env python3
"""Single-connection development bridge from a bound WeCom user to OpenCode V2.

This is a development tool, separate from SFSS's production approval adapter.
Install websocket-client in a dedicated environment to use --listen.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import time
import uuid


HELP = ('SFSS 开发指令：\n'
        '帮助：查看命令\n状态：查询当前开发会话状态\n'
        '继续：继续 SFSS 开发\n指令 <内容>：将要求送入当前开发会话\n'
        '暂停：中断主开发会话（不保证停止已启动的子代理或后台任务）\n'
        '桥接运行期间生效；提交回执不表示任务已完成。')


def private_text(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd) as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError('expected owner-only regular file')
        text = stream.read(16385)
        if len(text) > 16384:
            raise ValueError('configuration file too large')
        return text.strip()


def credential(path, bot_id):
    text = private_text(path)
    if '=' not in text and not any(c.isspace() for c in text):
        secret = text
    else:
        values = {}
        for line in text.splitlines():
            key, sep, value = line.partition('=')
            if sep:
                values[key.strip()] = value.strip().strip('"\'')
        if values.get('WECOM_BOT_ID') != bot_id:
            raise ValueError('bot identity mismatch')
        secret = values.get('WECOM_BOT_SECRET', '')
    if not secret:
        raise ValueError('missing bot secret')
    return secret


class OpenCode:
    def __init__(self, session):
        if not re.fullmatch(r'ses_[A-Za-z0-9]+', session):
            raise ValueError('invalid session id')
        self.session = session

    def request(self, method, suffix='', body=None, *, active=False):
        path = '/api/session/active' if active else '/api/session/' + self.session + suffix
        args = ['opencode', 'api', method, path]
        if body is not None:
            args += ['--data', json.dumps(body, ensure_ascii=False)]
        result = subprocess.run(args, capture_output=True, text=True, timeout=20)
        if result.returncode:
            raise RuntimeError('OpenCode request failed')
        data = json.loads(result.stdout)
        if not isinstance(data, dict) or 'error' in data or '_tag' in data:
            raise RuntimeError('unexpected OpenCode response')
        return data

    def command(self, text, msgid):
        if text in {'帮助', 'help'}:
            return HELP
        if text in {'状态', 'status'}:
            data = self.request('get', active=True).get('data')
            if not isinstance(data, dict):
                raise RuntimeError('invalid active-session response')
            running = self.session in data
            return 'SFSS 主会话：' + ('执行中。' if running else '当前空闲。')
        if text in {'暂停', 'pause'}:
            result = self.request('post', '/interrupt?resume=false')
            if not isinstance(result.get('interrupted'), bool):
                raise RuntimeError('invalid interrupt response')
            return ('主会话已中断。' if result['interrupted'] else '主会话当前没有执行任务。') + \
                '已启动的子代理/后台任务可能仍运行。'
        if text in {'继续', 'continue'}:
            prompt = '继续 SFSS 架构升级，按已记录的计划推进，并通过企业微信发送里程碑进度。'
        elif text.startswith('指令 ') and text[3:].strip():
            prompt = text[3:].strip()
        else:
            return HELP
        message_id = 'msg_' + hashlib.sha256((self.session + ':' + msgid).encode()).hexdigest()[:26]
        result = self.request('post', '/prompt', {
            'id': message_id, 'text': '[来自已绑定企业微信用户的开发指令]\n' + prompt,
            'delivery': 'steer', 'resume': True,
        })
        if not isinstance(result.get('data'), dict) or result['data'].get('id') != message_id:
            raise RuntimeError('prompt admission not confirmed')
        return '已提交到 SFSS 开发会话；执行结果会在后续进度通知中反馈。'


def accepted_message(msg, bot_id, userid):
    if msg.get('cmd') != 'aibot_msg_callback':
        return None
    body = msg.get('body', {})
    if (body.get('aibotid') != bot_id or body.get('chattype') != 'single'
            or body.get('from', {}).get('userid') != userid
            or body.get('msgtype') != 'text' or body.get('compat_info')):
        return None
    text = body.get('text', {}).get('content')
    msgid = body.get('msgid')
    if not isinstance(text, str) or not 0 < len(text) <= 4000:
        return None
    if not isinstance(msgid, str) or not 0 < len(msgid) <= 256:
        return None
    return msgid, text.strip()


def database(path):
    os.umask(0o077)
    path = Path(path)
    if path.exists() and (path.is_symlink() or path.stat().st_mode & 0o077):
        raise ValueError('bridge database must be owner-only')
    db = sqlite3.connect(path)
    db.execute('CREATE TABLE IF NOT EXISTS received (id TEXT PRIMARY KEY, state TEXT NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS notices (id INTEGER PRIMARY KEY, text TEXT NOT NULL, state TEXT NOT NULL)')
    db.commit()
    return db


def handle_message(msg, bot_id, userid, db, api):
    accepted = accepted_message(msg, bot_id, userid)
    if accepted is None:
        return
    msgid, text = accepted
    if db.execute('SELECT 1 FROM received WHERE id=?', (msgid,)).fetchone():
        return
    # Persist before external effects: a crash gives an explicit unknown outcome,
    # never an automatic replay of a potentially accepted instruction.
    db.execute('INSERT INTO received VALUES (?,?)', (msgid, 'processing'))
    db.commit()
    try:
        reply = api.command(text, msgid)
        state = 'submitted'
    except Exception:
        reply = '未能确认指令提交结果，请在 OpenCode 核对后再重试。'
        state = 'unknown'
    with db:
        db.execute('UPDATE received SET state=? WHERE id=?', (state, msgid))
        db.execute("INSERT INTO notices(text,state) VALUES (?,'queued')", (reply,))


def listen(args, db):
    import websocket
    target = json.loads(private_text(args.recipient))
    if target.get('chat_type') != 1 or not isinstance(target.get('chatid'), str) or not target['chatid']:
        raise ValueError('bound single-chat recipient required')
    secret = credential(args.credentials, args.bot_id)
    api = OpenCode(args.session)
    api.request('get')
    deadline = time.monotonic() + args.hours * 3600
    failures = 0
    while time.monotonic() < deadline:
        ws = None
        try:
            ws = websocket.create_connection('wss://openws.work.weixin.qq.com', timeout=10,
                                             http_no_proxy=['openws.work.weixin.qq.com'])
            def send(cmd, body):
                req = str(uuid.uuid4())
                ws.send(json.dumps({'cmd': cmd, 'headers': {'req_id': req}, 'body': body}))
                return req
            auth = send('aibot_subscribe', {'bot_id': args.bot_id, 'secret': secret})
            subscribed = False
            started = heartbeat = last_ack = time.monotonic()
            pending = {}
            while time.monotonic() < deadline:
                try:
                    raw = ws.recv()
                    if not raw:
                        raise ConnectionError('closed')
                    msg = json.loads(raw)
                except websocket.WebSocketTimeoutException:
                    msg = {}
                request = msg.get('headers', {}).get('req_id')
                if request == auth:
                    if msg.get('errcode') != 0:
                        raise ValueError('subscription rejected')
                    subscribed = True
                    failures = 0
                    print('bridge_authenticated', flush=True)
                if msg.get('cmd') == 'aibot_event_callback' and \
                        msg.get('body', {}).get('event', {}).get('eventtype') == 'disconnected_event':
                    print('bridge_replaced_by_another_connection', flush=True)
                    return
                if request in pending:
                    kind, rowid = pending.pop(request)
                    last_ack = time.monotonic()
                    if kind == 'notice':
                        with db:
                            db.execute('UPDATE notices SET state=? WHERE id=?',
                                       ('sent' if msg.get('errcode') == 0 else 'failed', rowid))
                        print('notice_ack:', msg.get('errcode'), flush=True)
                if subscribed:
                    handle_message(msg, args.bot_id, target['chatid'], db, api)
                    if not any(kind == 'notice' for kind, _ in pending.values()):
                        row = db.execute("SELECT id,text FROM notices WHERE state='queued' ORDER BY id LIMIT 1").fetchone()
                        if row:
                            with db:
                                db.execute("UPDATE notices SET state='sending' WHERE id=?", (row[0],))
                            req = send('aibot_send_msg', {**target, 'msgtype': 'markdown',
                                                       'markdown': {'content': row[1]}})
                            pending[req] = ('notice', row[0])
                    if time.monotonic() - heartbeat >= 25:
                        pending[send('ping', {})] = ('heartbeat', None)
                        heartbeat = time.monotonic()
                if not subscribed and time.monotonic() - started > 20:
                    raise TimeoutError('subscription timeout')
                if time.monotonic() - last_ack > 75:
                    raise TimeoutError('ack timeout')
        except ValueError:
            print('bridge_configuration_or_subscription_error', flush=True)
            return
        except Exception as exc:
            failures += 1
            print('bridge_transport_error:', type(exc).__name__, flush=True)
            if failures >= 5:
                return
            time.sleep(min(30, 2 ** failures))
        finally:
            if ws is not None:
                ws.close()
    print('bridge_time_limit_reached', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db', required=True)
    parser.add_argument('--notify', help='Queue a milestone message for the existing listener')
    parser.add_argument('--session', default=os.getenv('OPENCODE_SESSION_ID'))
    parser.add_argument('--bot-id')
    parser.add_argument('--credentials')
    parser.add_argument('--recipient')
    parser.add_argument('--hours', type=float, default=4)
    args = parser.parse_args()
    with database(args.db) as db:
        if args.notify:
            if len(args.notify.encode('utf-8')) > 3500:
                parser.error('notification too long')
            db.execute("INSERT INTO notices(text,state) VALUES (?,'queued')", (args.notify,))
            print('notification_queued')
            return
        if not all((args.session, args.bot_id, args.credentials, args.recipient)) or not 0 < args.hours <= 24:
            parser.error('listener requires session, bot-id, credentials, recipient and 0 < hours <= 24')
        with open(args.db + '.lock', 'w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with db:
                interrupted = db.execute("UPDATE received SET state='unknown' WHERE state='processing'").rowcount
                uncertain = db.execute("UPDATE notices SET state='unknown' WHERE state='sending'").rowcount
                if interrupted or uncertain:
                    db.execute("INSERT INTO notices(text,state) VALUES (?,'queued')",
                               ('桥接上次中断，有指令或通知结果未知；不会自动重放，请在 OpenCode 核对。',))
            listen(args, db)


if __name__ == '__main__':
    main()
