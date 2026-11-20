"""Injected upload/stream boundary tests, not PostgreSQL or real mTLS tests."""

import asyncio
import hashlib
import importlib.util
import json
import unittest
import uuid
from unittest.mock import patch


HAS_ASGI = all(importlib.util.find_spec(name) is not None for name in ('fastapi', 'httpx'))
if HAS_ASGI:
    from fastapi.testclient import TestClient
    from sfss.api_v2 import create_app
    from sfss.pg_transfers import AccessDenied, PART_SIZE, TransferError
    from sfss.zone_policy import Principal


class FakeSessions:
    def authenticate_human(self, *, token, verified_certificate_identity, auth_backend):
        if token != 'secret-token' or verified_certificate_identity != 'cert-blue':
            raise ValueError('secret-token cert-blue /private/postgres')
        return Principal('alice', 'blue')


class FakeUploads:
    def __init__(self):
        self.calls = []
        self.failure = None
        self.put_failure = None
        self.stream = None
        self.metadata = {'transfer': {'size_bytes': 5},
                         'upload': {'state': 'uploading', 'part_size': 4, 'part_count': 2},
                         'parts': []}

    def record(self, action, principal, identity, upload_id):
        # Every service invocation must be outside the event-loop thread.
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            raise AssertionError('synchronous service called on the event loop')
        self.calls.append((action, principal, identity, upload_id))
        if self.failure:
            raise self.failure

    def describe(self, principal, verified_certificate_identity, upload_id):
        self.record('describe', principal, verified_certificate_identity, upload_id)
        return self.metadata

    def put_part(self, principal, verified_certificate_identity, upload_id,
                 part_number, stream, size_bytes, expected_sha256, *, request_id=None):
        self.record('put', principal, verified_certificate_identity, upload_id)
        self.stream = stream
        assert not stream.closed
        assert stream.tell() == 0
        digest = hashlib.sha256()
        received = 0
        while True:
            block = stream.read(65536)
            if not block:
                break
            received += len(block)
            digest.update(block)
        self.put_args = dict(part_number=part_number, size_bytes=size_bytes,
                             expected_sha256=expected_sha256, request_id=request_id)
        if self.put_failure:
            raise self.put_failure
        if received != size_bytes or digest.hexdigest() != expected_sha256:
            error = TransferError('secret-token cert-blue /private/postgres')
            error.status, error.code = 422, 'upload_invalid'
            raise error
        return {'part_number': part_number, 'size_bytes': size_bytes, 'sha256': expected_sha256}

    def complete(self, principal, verified_certificate_identity, upload_id,
                 expected_sha256, *, request_id=None):
        self.record('complete', principal, verified_certificate_identity, upload_id)
        self.complete_args = dict(expected_sha256=expected_sha256, request_id=request_id)
        return {'state': 'pending_scan', 'sha256': expected_sha256}


@unittest.skipUnless(HAS_ASGI, 'optional FastAPI/httpx development dependencies absent')
class UploadAPITests(unittest.TestCase):
    def setUp(self):
        self.service = FakeUploads()
        self.app = self.make_app()
        self.client = TestClient(self.app)
        self.addCleanup(self.client.close)
        self.digest = hashlib.sha256(b'data').hexdigest()
        self.headers = [('authorization', 'Bearer secret-token'),
                        ('content-length', '4'), ('content-type', 'application/octet-stream'),
                        ('x-part-sha256', self.digest)]

    def make_app(self, **kwargs):
        options = dict(repository=object(), sessions=FakeSessions(), upload_service=self.service,
                       resolve_gateway=lambda request: 'cert-blue',
                       allowed_origins=('https://sfss.example',))
        options.update(kwargs)
        return create_app(**options)

    def raw(self, *, path='/v2/uploads/upload-1/parts/1', method='PUT', headers=None,
            events=None, forbid_read=False, app=None):
        """Control receive frames, including framing TestClient would normalize."""
        frames = iter(events if events is not None else [
            {'type': 'http.request', 'body': b'data', 'more_body': False}])
        reads, messages = [], []

        async def receive():
            reads.append(True)
            if forbid_read:
                raise AssertionError('request body consumed before authorization/header checks')
            return next(frames, {'type': 'http.disconnect'})

        async def send(message):
            messages.append(message)

        scope = {'type': 'http', 'asgi': {'version': '3.0', 'spec_version': '2.4'},
                 'http_version': '1.1', 'method': method, 'scheme': 'https',
                 'path': path, 'raw_path': path.encode(), 'query_string': b'',
                 'root_path': '', 'server': ('sfss.example', 443),
                 'client': ('127.0.0.1', 1234),
                 'headers': [(key.encode(), value.encode()) for key, value in
                             (self.headers if headers is None else headers)]}
        asyncio.run((app or self.app)(scope, receive, send))
        start = next(message for message in messages if message['type'] == 'http.response.start')
        body = b''.join(message.get('body', b'') for message in messages
                        if message['type'] == 'http.response.body')
        result = (start['status'], json.loads(body),
                  {key.decode(): value.decode() for key, value in start['headers']}, len(reads))
        if forbid_read:
            self.assertEqual(result[3], 0)
        return result

    def error(self, result, status):
        actual, body, headers, _ = result
        self.assertEqual(actual, status, body)
        self.assertEqual(set(body), {'error', 'request_id'})
        self.assertEqual(set(body['error']), {'code', 'message'})
        self.assertEqual(str(uuid.UUID(body['request_id'])), body['request_id'])
        self.assertEqual(body['request_id'], headers['x-request-id'])
        self.assertEqual(headers['cache-control'], 'no-store')
        for sensitive in ('secret-token', 'cert-blue', '/private/postgres'):
            self.assertNotIn(sensitive, json.dumps(body))

    def replacing(self, key, value):
        return [(k, v) for k, v in self.headers if k != key] + [(key, value)]

    def test_get_returns_real_metadata_and_requires_authentication(self):
        result = self.raw(method='GET', path='/v2/uploads/upload-1', forbid_read=True)
        self.assertEqual(result[0], 200)
        self.assertEqual(result[1], self.service.metadata)
        self.assertEqual(self.service.calls[0][1:], (Principal('alice', 'blue'), 'cert-blue', 'upload-1'))
        self.error(self.raw(method='GET', path='/v2/uploads/upload-1', headers=[],
                            forbid_read=True), 401)

    def test_authentication_ingress_and_service_rejections_never_read_body(self):
        self.error(self.raw(method='GET', path='/v2/uploads/upload-1', forbid_read=True,
                            app=self.make_app(upload_service=None)), 503)
        for method, path in (('PUT', '/v2/uploads/upload-1/parts/1'),
                             ('POST', '/v2/uploads/upload-1/complete')):
            with self.subTest(method=method):
                self.error(self.raw(method=method, path=path, headers=[], forbid_read=True), 401)
                self.error(self.raw(method=method, path=path, forbid_read=True,
                    app=self.make_app(resolve_gateway=None)), 503)
                self.error(self.raw(method=method, path=path, forbid_read=True,
                    app=self.make_app(resolve_gateway=lambda request: '')), 403)
                self.error(self.raw(method=method, path=path, forbid_read=True,
                    app=self.make_app(resolve_gateway=lambda request: 'cert-green')), 401)
                self.error(self.raw(method=method, path=path, forbid_read=True,
                    app=self.make_app(upload_service=None)), 503)
        self.assertEqual(self.service.calls, [])
        self.service.failure = AccessDenied('secret-token cert-blue /private/postgres')
        self.error(self.raw(forbid_read=True), 403)
        self.assertEqual([call[0] for call in self.service.calls], ['describe'])

    def test_headers_are_checked_before_body(self):
        invalid = [([(k, v) for k, v in self.headers if k != 'content-length'], 411),
                   (self.headers + [('content-length', '4')], 400),
                   (self.headers + [('transfer-encoding', 'chunked')], 400),
                   ([(k, v) for k, v in self.headers if k != 'content-length']
                    + [('transfer-encoding', 'chunked')], 400),
                   (self.headers + [('content-type', 'application/octet-stream')], 415)]
        for value in ('-1', '+4', '4.0', ' 4', '4 ', '4,4', ''):
            invalid.append((self.replacing('content-length', value), 400))
        for value in (str(PART_SIZE + 1), '9' * 100):
            invalid.append((self.replacing('content-length', value), 413))
        for value in ('0', '3', '5'):
            invalid.append((self.replacing('content-length', value), 422))
        for value in ('text/plain', 'application/octet-stream; charset=utf-8', ''):
            invalid.append((self.replacing('content-type', value), 415))
        invalid.append(([(k, v) for k, v in self.headers if k != 'content-type'], 415))
        for value in ('', 'a' * 63, 'A' * 64, 'g' * 64, 'a' * 64 + '\n'):
            invalid.append((self.replacing('x-part-sha256', value), 422))
        invalid.append((self.headers + [('x-part-sha256', self.digest)], 422))
        for headers, status in invalid:
            with self.subTest(headers=headers):
                self.error(self.raw(headers=headers, forbid_read=True), status)
        self.assertTrue(all(call[0] == 'describe' for call in self.service.calls))

    def test_state_part_number_and_plan_checks_precede_stream(self):
        for number in ('0', '-1', '3', 'x', '1.0', '9' * 100):
            with self.subTest(number=number):
                self.error(self.raw(path='/v2/uploads/upload-1/parts/' + number,
                                    forbid_read=True), 422)
        self.service.metadata['upload']['state'] = 'completed'
        self.error(self.raw(forbid_read=True), 409)
        self.service.metadata['upload'].update(state='uploading', part_size=PART_SIZE + 1)
        self.service.metadata['transfer']['size_bytes'] = PART_SIZE + 1
        self.error(self.raw(forbid_read=True), 413)

    def test_success_arguments_request_id_and_closed_stream(self):
        claimed = str(uuid.uuid4())
        result = self.raw(headers=self.headers + [('x-request-id', claimed)])
        self.assertEqual(result[0], 200, result[1])
        self.assertEqual(result[1], {'part_number': 1, 'size_bytes': 4, 'sha256': self.digest})
        server_id = result[2]['x-request-id']
        self.assertNotEqual(server_id, claimed)
        self.assertEqual(self.service.put_args, dict(part_number=1, size_bytes=4,
            expected_sha256=self.digest, request_id=server_id))
        self.assertTrue(self.service.stream.closed)
        self.assertEqual([call[0] for call in self.service.calls], ['describe', 'put'])

    def test_last_part_uses_remaining_size(self):
        digest = hashlib.sha256(b'z').hexdigest()
        headers = [(k, v) for k, v in self.headers if k not in ('content-length', 'x-part-sha256')]
        result = self.raw(path='/v2/uploads/upload-1/parts/2',
            headers=headers + [('content-length', '1'), ('x-part-sha256', digest)],
            events=[{'type': 'http.request', 'body': b'z'}])
        self.assertEqual(result[0], 200, result[1])
        self.assertEqual(self.service.put_args['size_bytes'], 1)

    def test_short_long_and_disconnected_streams_close_temporary_files(self):
        import tempfile
        original = tempfile.SpooledTemporaryFile
        files = []

        def tracked(*args, **kwargs):
            result = original(*args, **kwargs)
            files.append(result)
            self.assertEqual(kwargs['max_size'], 1024 * 1024)
            return result

        cases = [([{'type': 'http.request', 'body': b'dat'}], 422),
                 ([{'type': 'http.request', 'body': b'data', 'more_body': True},
                   {'type': 'http.request', 'body': b'x', 'more_body': True},
                   {'type': 'http.request', 'body': b'never read'}], 413),
                 ([{'type': 'http.request', 'body': b'd', 'more_body': True},
                   {'type': 'http.disconnect'}], 400)]
        with patch('sfss.api_v2.tempfile.SpooledTemporaryFile', side_effect=tracked):
            for events, status in cases:
                result = self.raw(events=events)
                self.error(result, status)
                self.assertTrue(files[-1].closed)
                if status == 413:
                    self.assertEqual(result[3], 2)
        self.assertTrue(all(call[0] == 'describe' for call in self.service.calls))

    def test_hard_limit_valid_stream_rolls_to_disk_without_giant_test_allocation(self):
        self.service.metadata['upload'].update(part_size=PART_SIZE, part_count=1)
        self.service.metadata['transfer']['size_bytes'] = PART_SIZE
        block = b'x' * 65536
        digest = hashlib.sha256()
        for _ in range(PART_SIZE // len(block)):
            digest.update(block)
        headers = [(k, v) for k, v in self.headers if k not in ('content-length', 'x-part-sha256')]
        events = [{'type': 'http.request', 'body': block, 'more_body': True}
                  for _ in range(PART_SIZE // len(block))]
        events[-1]['more_body'] = False
        result = self.raw(headers=headers + [('content-length', str(PART_SIZE)),
                          ('x-part-sha256', digest.hexdigest())], events=events)
        self.assertEqual(result[0], 200, result[1])
        self.assertTrue(self.service.stream._rolled)
        self.assertTrue(self.service.stream.closed)

    def test_wrong_content_hash_and_service_errors_are_safe(self):
        self.error(self.raw(events=[{'type': 'http.request', 'body': b'evil'}]), 422)
        self.assertTrue(self.service.stream.closed)
        for status in (404, 422, 503):
            error = TransferError('secret-token cert-blue /private/postgres')
            error.status, error.code = status, 'upload_error'
            self.service.failure = error
            self.error(self.raw(forbid_read=True), status)
            self.error(self.raw(method='GET', path='/v2/uploads/upload-1', forbid_read=True), status)
            self.error(self.raw(method='POST', path='/v2/uploads/upload-1/complete',
                events=[{'type': 'http.request',
                         'body': json.dumps({'sha256': self.digest}).encode()}]), status)
        self.service.failure = None
        self.service.put_failure = error
        self.error(self.raw(), 503)
        self.assertTrue(self.service.stream.closed)

    def test_cookie_csrf_precedes_body_on_both_writes(self):
        headers = [(k, v) for k, v in self.headers if k != 'authorization']
        headers.append(('cookie', 'sfss_v2_session=secret-token'))
        for method, path in (('PUT', '/v2/uploads/upload-1/parts/1'),
                             ('POST', '/v2/uploads/upload-1/complete')):
            for extra in ([], [('origin', 'https://sfss.example')],
                          [('origin', 'https://evil.example'), ('x-sfss-csrf', '1')]):
                self.error(self.raw(method=method, path=path, headers=headers + extra,
                                    forbid_read=True), 403)
        self.assertFalse(self.service.calls)
        self.assertEqual(self.raw(headers=headers + [('origin', 'https://sfss.example'),
                             ('x-sfss-csrf', '1')])[0], 200)
        result = self.raw(method='POST', path='/v2/uploads/upload-1/complete',
            headers=headers + [('origin', 'https://sfss.example'), ('x-sfss-csrf', '1')],
            events=[{'type': 'http.request', 'body': json.dumps({'sha256': self.digest}).encode()}])
        self.assertEqual(result[0], 200, result[1])

    def test_complete_strict_body_and_real_state_and_request_id(self):
        url = '/v2/uploads/upload-1/complete'
        headers = {'Authorization': 'Bearer secret-token', 'X-Request-ID': str(uuid.uuid4())}
        for body in ({'sha256': self.digest, 'source_zone_id': 'blue'},
                     {'sha256': self.digest, 'owner_id': 'alice'}, {},
                     {'sha256': True}, {'sha256': 'A' * 64}, {'sha256': self.digest + '\n'}):
            response = self.client.post(url, json=body, headers=headers)
            self.assertEqual(response.status_code, 422, response.text)
        response = self.client.post(url, content=b'{', headers=headers)
        self.assertEqual(response.status_code, 422)
        self.assertFalse(self.service.calls)
        response = self.client.post(url, json={'sha256': self.digest}, headers=headers)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json(), {'state': 'pending_scan', 'sha256': self.digest})
        self.assertNotEqual(response.headers['x-request-id'], headers['X-Request-ID'])
        self.assertEqual(self.service.complete_args, dict(expected_sha256=self.digest,
            request_id=response.headers['x-request-id']))
        self.assertEqual(response.headers['cache-control'], 'no-store')
        self.error(self.raw(method='POST', path=url,
            events=[{'type': 'http.request', 'body': b'x' * 4097}]), 413)
        self.error(self.raw(method='POST', path=url,
            events=[{'type': 'http.disconnect'}]), 400)


if __name__ == '__main__':
    unittest.main()
