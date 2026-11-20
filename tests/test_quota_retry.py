"""Offline quota monitor tests: no real prompt submissions or model calls."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit


SPEC = importlib.util.spec_from_file_location(
    'quota_retry', Path(__file__).resolve().parents[1] / 'scripts/quota_retry.py')
qr = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(qr)
MODEL = {'providerID': qr.SOL[0], 'id': qr.SOL[1]}
PARENT, CHILD = 'ses_parent', 'ses_child'


def assistant(mid='msg_error', stamp=101):
    return {'id': mid, 'type': 'assistant', 'model': dict(MODEL),
            'time': {'created': (stamp - 1) * 1000, 'completed': stamp * 1000},
            'error': {'type': 'provider.invalid-request', 'status': 200,
                      'message': 'provider rejected request',
                      'response': {'body': json.dumps({'error': {
                          'code': 'subscription_sharing_usage_limit_exceeded'}})}}}


class FakeAPI:
    def __init__(self):
        base = {'projectID': 'proj_test', 'location': {'directory': '/work'},
                'time': {'created': 1000, 'updated': 101000, 'idle': 101000},
                'model': dict(MODEL), 'outcome': 'failed'}
        self.sessions = {PARENT: {**copy.deepcopy(base), 'id': PARENT},
                         CHILD: {**copy.deepcopy(base), 'id': CHILD, 'parentID': PARENT}}
        self.messages = {sid: {'assistant': assistant(), 'user': {
            'id': 'msg_user', 'type': 'user', 'time': {'created': 90000}}}
            for sid in self.sessions}
        self.active, self.inbox, self.posts, self.calls = {}, [], [], []
        self.post_error = None
        self.post_result = None
        self.before_post = None

    def request(self, method, path, body=None):
        self.calls.append((method, path, body))
        url = urlsplit(path)
        if method == 'post':
            self.posts.append((path, body))
            if self.before_post:
                self.before_post()
            if self.post_error:
                raise self.post_error
            return self.post_result or {'data': {'id': body['id']}}
        if url.path == '/api/session':
            return {'data': [copy.deepcopy(self.sessions[CHILD])], 'cursor': {'next': None}}
        if url.path == '/api/session/active':
            return {'data': self.active}
        parts = url.path.split('/')
        sid = parts[3]
        if len(parts) == 4:
            return {'data': copy.deepcopy(self.sessions[sid])}
        if parts[4] == 'inbox':
            return {'data': self.inbox}
        kind = parse_qs(url.query)['type'][0]
        item = self.messages[sid].get(kind)
        return {'data': [copy.deepcopy(item)] if item else []}


class QuotaErrorTests(unittest.TestCase):
    def test_only_structured_provider_quota(self):
        for code in qr.CODES:
            m = assistant()
            m['error']['response']['body'] = json.dumps({'error': {'code': code}})
            self.assertTrue(qr.quota_error(m))
        for kind in ('user', 'tool', 'synthetic'):
            m = assistant(); m['type'] = kind
            self.assertFalse(qr.quota_error(m))
        for kind in ('provider.transport', 'provider.timeout', 'unknown'):
            m = assistant(); m['error']['type'] = kind
            self.assertFalse(qr.quota_error(m))

    def test_text_status_and_network_errors_do_not_count(self):
        for body in ('quota exceeded', '{', '[]', 'null',
                     json.dumps({'error': {'message': 'insufficient_quota'}}),
                     json.dumps({'error': {'code': 'rate_limit_exceeded'}})):
            m = assistant(); m['error']['response']['body'] = body
            m['error']['message'] = 'insufficient_quota quota exceeded'
            m['error']['status'] = 429
            self.assertFalse(qr.quota_error(m))
        self.assertFalse(qr.quota_error({'type': 'assistant', 'content': [assistant()]}))


class WatchdogTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / 'state.db')
        self.clock = [100.0]
        self.api = FakeAPI()
        # The orchestration parent stays Astra; only its Sol child may retry.
        self.api.sessions[PARENT]['model'] = {'providerID': 'other', 'id': 'astra'}
        self.db = qr.open_db(self.path)
        self.w = qr.Watchdog(self.db, PARENT, self.api, lambda: self.clock[0])

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def rows(self):
        return self.db.execute('SELECT * FROM retries').fetchall()

    def arm(self):
        self.clock[0] = 102
        self.w.tick()
        self.assertEqual(len(self.rows()), 1)
        return self.rows()[0]

    def due(self):
        row = self.arm()
        self.clock[0] = row['deadline']
        return row

    def restart(self):
        self.db.close()
        self.db = qr.open_db(self.path)
        self.w = qr.Watchdog(self.db, PARENT, self.api, lambda: self.clock[0])
        self.w.recover()

    def test_dedupe_deadline_countdown_and_restart(self):
        row = self.arm()
        self.assertEqual(row['deadline'], 101 + 5 * 3600)
        self.clock[0] = 1000
        self.restart()
        self.w.tick()
        self.assertEqual(len(self.rows()), 1)
        self.assertEqual(self.rows()[0]['deadline'], row['deadline'])
        self.assertEqual(self.w.status()['retries'][0]['remaining_seconds'], 17101)
        self.clock[0] = row['deadline'] - .01
        self.w.tick()
        self.assertEqual(self.api.posts, [])
        self.clock[0] = row['deadline']
        self.w.tick(); self.w.tick(); self.restart(); self.w.tick()
        self.assertEqual(len(self.api.posts), 1)
        self.assertEqual(self.rows()[0]['state'], 'submitted')
        self.assertEqual(self.api.posts[0][1]['id'], row['message_id'])
        self.assertEqual(self.api.posts[0][1]['delivery'], 'queue')
        self.assertTrue(self.api.posts[0][1]['resume'])
        self.assertEqual({method for method, _, _ in self.api.calls}, {'get', 'post'})

    def test_new_quota_event_gets_new_five_hours(self):
        row = self.due(); self.w.tick()
        self.api.messages[CHILD]['assistant'] = assistant('msg_new', row['deadline'] + 10)
        self.clock[0] += 11
        self.w.tick()
        self.assertEqual(len(self.rows()), 2)
        new = next(r for r in self.rows() if r['error_id'] == 'msg_new')
        self.assertEqual(new['deadline'], row['deadline'] + 10 + qr.WAIT_SECONDS)
        self.assertNotEqual(new['message_id'], row['message_id'])
        self.assertEqual(len(self.api.posts), 1)

    def test_manual_continuation_cancels_before_deadline(self):
        self.arm()
        self.api.messages[CHILD]['user']['time']['created'] = 102000
        self.w.tick()
        self.assertEqual(self.rows()[0]['state'], 'cancelled')
        self.clock[0] += qr.WAIT_SECONDS
        self.w.tick(); self.restart(); self.w.tick()
        self.assertEqual(self.api.posts, [])
        self.assertEqual(len(self.rows()), 1)

    def test_changed_state_cancels(self):
        mutations = [
            lambda: self.api.active.update({CHILD: {'type': 'running'}}),
            lambda: self.api.inbox.append({'id': 'msg_manual'}),
            lambda: self.api.sessions[CHILD].update(outcome='succeeded'),
            lambda: self.api.sessions[CHILD].update(parentID='ses_elsewhere'),
            lambda: self.api.sessions[CHILD]['location'].update(directory='/elsewhere'),
            lambda: self.api.sessions[CHILD]['model'].update(variant='changed'),
            lambda: self.api.sessions[CHILD]['model'].update(id='fallback'),
            lambda: self.api.sessions[CHILD]['time'].update(archived=103000),
            lambda: self.api.messages[CHILD]['assistant'].update(id='msg_other'),
            lambda: self.api.messages[CHILD]['user']['time'].update(created=None),
        ]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                self.api = FakeAPI()
                self.w.api = self.api
                self.api.sessions[PARENT]['model']['id'] = 'astra'
                self.db.execute('DELETE FROM retries')
                self.clock[0] = 102
                self.w.tick()
                mutate()
                self.w.tick()
                self.assertEqual(self.rows()[0]['state'], 'cancelled')
                self.assertEqual(self.api.posts, [])

    def test_cancel_persists_and_is_local_only(self):
        self.due()
        self.w.cancel()
        self.restart()
        self.assertFalse(self.w.tick())
        self.assertFalse(self.w.status()['enabled'])
        self.assertEqual(self.rows()[0]['state'], 'cancelled')
        self.assertEqual(self.api.posts, [])

    def test_ambiguous_submission_never_replayed(self):
        self.due()
        self.api.post_error = TimeoutError('accepted but reply lost')
        self.w.tick(); self.restart(); self.w.tick()
        self.assertEqual(self.rows()[0]['state'], 'unknown')
        self.assertEqual(len(self.api.posts), 1)

    def test_unexpected_response_never_replayed(self):
        self.due()
        self.api.post_result = {'data': {'id': 'msg_wrong'}}
        self.w.tick(); self.restart(); self.w.tick()
        self.assertEqual(self.rows()[0]['state'], 'unknown')
        self.assertEqual(len(self.api.posts), 1)

    def test_process_crash_after_intent_never_replayed(self):
        self.due()
        def crash():
            # A second connection proves intent was committed BEFORE the POST.
            other = sqlite3.connect(self.path)
            try:
                self.assertEqual(other.execute('SELECT state FROM retries').fetchone()[0], 'submitting')
            finally:
                other.close()
            raise KeyboardInterrupt()
        self.api.before_post = crash
        with self.assertRaises(KeyboardInterrupt):
            self.w.tick()
        self.assertEqual(self.rows()[0]['state'], 'submitting')
        self.restart(); self.w.tick()
        self.assertEqual(self.rows()[0]['state'], 'unknown')
        self.assertEqual(len(self.api.posts), 1)

    def test_api_read_failure_does_not_submit(self):
        self.due()
        with patch.object(self.api, 'request', side_effect=RuntimeError('offline')):
            with self.assertRaises(RuntimeError):
                self.w.tick()
        self.assertEqual(self.rows()[0]['state'], 'pending')
        self.assertEqual(self.api.posts, [])

    def test_model_event_time_and_scope_filters(self):
        self.w.discover()
        for change in ('old', 'unknown_time', 'wrong_message_model', 'wrong_session_model'):
            self.api.messages[CHILD]['assistant'] = assistant()
            info = copy.deepcopy(self.api.sessions[CHILD])
            if change == 'old':
                self.api.messages[CHILD]['assistant'] = assistant(stamp=99)
            elif change == 'unknown_time':
                self.api.messages[CHILD]['assistant']['time'] = {}
                info['time'] = {}
            elif change == 'wrong_message_model':
                self.api.messages[CHILD]['assistant']['model']['id'] = 'fallback'
            else:
                info['model']['id'] = 'fallback'
            self.w.record(CHILD, info)
            self.assertEqual(self.rows(), [])
        self.api.sessions[CHILD]['location']['directory'] = '/elsewhere'
        self.assertNotIn(CHILD, self.w.discover())

    def test_parent_binding(self):
        with self.assertRaises(ValueError):
            qr.Watchdog(self.db, 'ses_other', self.api)
        self.w.discover()
        self.api.sessions[PARENT]['location']['directory'] = '/elsewhere'
        with self.assertRaises(ValueError):
            self.w.discover()

    def test_sol_parent_is_allowed_but_never_switches_models(self):
        self.api.sessions[PARENT]['model'] = dict(MODEL)
        self.clock[0] = 102
        self.w.tick()
        self.assertEqual({r['session'] for r in self.rows()}, {PARENT, CHILD})
        self.clock[0] = 101 + qr.WAIT_SECONDS
        self.w.tick()
        self.assertEqual(len(self.api.posts), 2)
        self.assertTrue(all(path.endswith('/prompt') for path, _ in self.api.posts))

    def test_stale_row_cannot_submit_after_cancel(self):
        row = self.due()
        self.w.cancel()
        self.w.process(row)
        self.assertEqual(self.api.posts, [])

    def test_initial_cutoff_is_explicit_and_immutable(self):
        self.api.messages[CHILD]['assistant'] = assistant(stamp=99)
        self.w.tick()
        self.assertEqual(self.rows(), [])
        with self.assertRaises(ValueError):
            qr.Watchdog(self.db, PARENT, self.api, lambda: 100, since=90)
        with self.assertRaises(ValueError):
            qr.Watchdog(self.db, PARENT, self.api, lambda: 100, since=101)
        other = qr.open_db(str(Path(self.tmp.name) / 'initial.db'))
        try:
            watcher = qr.Watchdog(other, PARENT, self.api, lambda: 100, since=90)
            watcher.tick()
            row = other.execute('SELECT * FROM retries').fetchone()
            self.assertEqual(row['deadline'], 99 + qr.WAIT_SECONDS)
            self.assertEqual(watcher.control()['armed_at'], 90)
        finally:
            other.close()

    def test_pagination_and_bad_cursor(self):
        original = self.api.request
        pages = []
        def paged(method, path, body=None):
            if urlsplit(path).path != '/api/session':
                return original(method, path, body)
            query = parse_qs(urlsplit(path).query)
            pages.append(query)
            if 'cursor' not in query:
                return {'data': [{'id': 'ses_other', 'parentID': 'ses_elsewhere'}],
                        'cursor': {'next': 'opaque'}}
            return {'data': [copy.deepcopy(self.api.sessions[CHILD])], 'cursor': {'next': None}}
        with patch.object(self.api, 'request', side_effect=paged):
            self.assertIn(CHILD, self.w.discover())
        self.assertEqual(pages[1]['cursor'], ['opaque'])
        self.assertNotIn('order', pages[1])
        def repeated(method, path, body=None):
            if urlsplit(path).path == '/api/session':
                return {'data': [copy.deepcopy(self.api.sessions[CHILD])], 'cursor': {'next': 'same'}}
            return original(method, path, body)
        with patch.object(self.api, 'request', side_effect=repeated):
            with self.assertRaises(ValueError):
                self.w.discover()

    def test_notices_forwarded_once(self):
        self.arm()
        target = str(Path(self.tmp.name) / 'notify.db')
        self.w.flush_notices(target); self.w.flush_notices(target)
        other = qr.open_db(target)
        try:
            self.assertEqual(other.execute('SELECT count(*) FROM notices').fetchone()[0], 1)
        finally:
            other.close()


class LocalSafetyTests(unittest.TestCase):
    def test_status_does_not_arm_missing_state_and_watch_lock_is_exclusive(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / 'state.db')
            mask = os.umask(0o077)
            try:
                with patch('sys.argv', ['quota_retry', '--state', path, '--parent', PARENT, '--status']), \
                        patch('builtins.print'), patch.object(qr.API, 'request') as request:
                    self.assertEqual(qr.main(), 1)
                    self.assertFalse(Path(path).exists())
                    request.assert_not_called()
                fd = qr.private_file(path + '.lock')
                try:
                    qr.fcntl.flock(fd, qr.fcntl.LOCK_EX | qr.fcntl.LOCK_NB)
                    with patch('sys.argv', ['quota_retry', '--state', path, '--parent', PARENT, '--watch']), \
                            patch('builtins.print'), patch.object(qr.API, 'request') as request:
                        self.assertEqual(qr.main(), 1)
                        request.assert_not_called()
                finally:
                    os.close(fd)
            finally:
                os.umask(mask)

    def test_private_files_and_repository_rejection(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'private' / 'state.db'
            db = qr.open_db(str(path)); db.close()
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
            link = Path(directory) / 'link'
            link.symlink_to(path)
            with self.assertRaises(OSError):
                qr.open_db(str(link))
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                qr.open_db(str(path))
        with self.assertRaises(ValueError):
            qr.external_path(Path(__file__).resolve().parents[1] / 'state.db')

    def test_cli_api_errors_and_shape(self):
        from subprocess import CompletedProcess
        with patch.object(qr.subprocess, 'run') as run:
            run.return_value = CompletedProcess([], 0, '{"data": []}', '')
            self.assertEqual(qr.API().request('get', '/api/session'), {'data': []})
            self.assertEqual(run.call_args.args[0], ['opencode', 'api', 'get', '/api/session'])
            for data in ('[]', '{"_tag":"Error"}', '{"error":"bad"}', 'invalid'):
                run.return_value = CompletedProcess([], 0, data, '')
                with self.assertRaises(ValueError):
                    qr.API().request('get', '/api/session')
            run.return_value = CompletedProcess([], 1, '', 'sensitive error')
            with self.assertRaisesRegex(RuntimeError, '^API request failed$'):
                qr.API().request('get', '/api/session')


if __name__ == '__main__':
    unittest.main()
