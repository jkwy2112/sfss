"""Injected ASGI boundary tests, not real mTLS or PostgreSQL integration."""

import importlib.util
import unittest
import uuid


HAS_ASGI = all(importlib.util.find_spec(name) is not None
               for name in ('fastapi', 'httpx'))
if HAS_ASGI:
    from fastapi.testclient import TestClient

    from sfss.api_v2 import create_app
    from sfss.pg_transfers import (AccessDenied, IdempotencyConflict, InvalidRequest,
                                   LimitExceeded, PolicyUnavailable,
                                   RepositoryUnavailable)
    from sfss.zone_policy import Principal


class FakeSessions:
    def __init__(self):
        self.calls = []
        self.failure = None
        self.kind = 'human'

    def authenticate_human(self, **kwargs):
        self.calls.append(kwargs)
        if self.failure:
            raise self.failure
        if kwargs['token'] != 'secret-token' or kwargs['verified_certificate_identity'] != 'cert-blue':
            raise ValueError('secret-token /private/postgres cert-blue')
        return Principal('alice', 'blue', kind=self.kind)


class FakeRepository:
    def __init__(self):
        self.calls = []
        self.failure = None

    def list_channels(self, principal, identity):
        self.calls.append(('channels', principal, identity))
        if self.failure:
            raise self.failure
        return [{'id': 'blue-green', 'destination_zone_id': 'green'}]

    def create_transfer(self, **kwargs):
        self.calls.append(('create', kwargs))
        if self.failure:
            raise self.failure
        return {'transfer': {'id': 'transfer-1'}, 'upload': {'id': 'upload-1'}}


@unittest.skipUnless(HAS_ASGI, 'optional FastAPI/httpx development dependencies absent')
class APIV2Tests(unittest.TestCase):
    def setUp(self):
        self.repository = FakeRepository()
        self.sessions = FakeSessions()
        self.body = dict(destination_zone_id='green', filename='sample.txt',
                         size_bytes=42, purpose='review')
        self.headers = {'Authorization': 'Bearer secret-token', 'Idempotency-Key': 'key-1'}
        self.client = self.make_client()

    def make_client(self, **kwargs):
        options = dict(repository=self.repository, sessions=self.sessions,
                       resolve_gateway=lambda request: 'cert-blue',
                       allowed_origins=('https://sfss.example',))
        options.update(kwargs)
        client = TestClient(create_app(**options))
        self.addCleanup(client.close)
        return client

    def assert_error(self, response, status):
        self.assertEqual(response.status_code, status, response.text)
        body = response.json()
        self.assertEqual(set(body), {'error', 'request_id'})
        self.assertEqual(set(body['error']), {'code', 'message'})
        self.assertEqual(str(uuid.UUID(body['request_id'])), body['request_id'])
        self.assertEqual(response.headers['x-request-id'], body['request_id'])
        for sensitive in ('secret-token', 'cert-blue', '/private/postgres'):
            self.assertNotIn(sensitive, response.text)

    def test_context_minimal_and_server_request_id(self):
        response = self.client.get('/v2/context', headers={**self.headers, 'X-Request-ID': 'client-id'})
        self.assertEqual(response.json(), {'principal': {'id': 'alice', 'kind': 'human'}, 'zone_id': 'blue'})
        self.assertNotEqual(response.headers['x-request-id'], 'client-id')
        self.assertEqual(response.headers['cache-control'], 'no-store')
        self.assertFalse(self.repository.calls)
        self.assertEqual(self.sessions.calls[0], dict(token='secret-token',
                         verified_certificate_identity='cert-blue', auth_backend='local'))

    def test_missing_or_empty_resolver_cannot_be_replaced_by_headers(self):
        for resolver, status in ((None, 503), (lambda request: '', 403)):
            with self.subTest(status=status):
                client = self.make_client(resolve_gateway=resolver)
                self.assert_error(client.get('/v2/channels', headers={**self.headers,
                    'X-SFSS-Gateway': 'cert-blue', 'X-SFSS-Zone': 'blue',
                    'X-SFSS-Principal': 'alice'}), status)
        self.assertFalse(self.sessions.calls)
        self.assertFalse(self.repository.calls)

    def test_unauthenticated_requests_never_reach_repository(self):
        for headers in ({}, {'Authorization': 'Basic secret-token'},
                        {'Authorization': 'Bearer wrong'}, {'Authorization': 'Bearer'}):
            self.assert_error(self.client.get('/v2/channels', headers=headers), 401)
        self.assertFalse(self.repository.calls)

    def test_cross_zone_replay_and_session_failure(self):
        client = self.make_client(resolve_gateway=lambda request: 'cert-green')
        self.assert_error(client.post('/v2/transfers', headers=self.headers, json=self.body), 401)
        self.sessions.failure = RuntimeError('secret-token cert-blue /private/postgres')
        self.assert_error(self.client.get('/v2/channels', headers=self.headers), 401)
        self.assertFalse(self.repository.calls)

    def test_service_principal_not_accepted(self):
        self.sessions.kind = 'service'
        self.assert_error(self.client.get('/v2/channels', headers=self.headers), 401)
        self.assertFalse(self.repository.calls)

    def test_bearer_cookie_ambiguity_even_when_cookie_empty(self):
        for value in ('secret-token', ''):
            self.client.cookies.set('sfss_v2_session', value)
            self.assert_error(self.client.get('/v2/channels', headers=self.headers), 400)
        self.assertFalse(self.repository.calls)
        self.assertFalse(self.sessions.calls)

    def test_cookie_get_and_write_csrf(self):
        self.client.cookies.set('sfss_v2_session', 'secret-token')
        self.assertEqual(self.client.get('/v2/context').status_code, 200)
        self.assertEqual(self.client.get('/v2/channels').status_code, 200)
        self.repository.calls.clear()
        for extra in ({}, {'Origin': 'https://sfss.example'}, {'X-SFSS-CSRF': '1'},
                      {'Origin': 'https://evil.example', 'X-SFSS-CSRF': '1'},
                      {'Origin': 'null', 'X-SFSS-CSRF': '1'},
                      {'Origin': 'https://sfss.example', 'X-SFSS-CSRF': '0'}):
            self.assert_error(self.client.post('/v2/transfers', json=self.body,
                headers={'Idempotency-Key': 'key-1', **extra}), 403)
        self.assertFalse(self.repository.calls)
        response = self.client.post('/v2/transfers', json=self.body, headers={
            'Idempotency-Key': 'key-1', 'Origin': 'https://sfss.example', 'X-SFSS-CSRF': '1'})
        self.assertEqual(response.status_code, 201)

    def test_cookie_write_denied_without_configured_origins(self):
        client = self.make_client(allowed_origins=())
        client.cookies.set('sfss_v2_session', 'secret-token')
        self.assert_error(client.post('/v2/transfers', json=self.body, headers={
            'Idempotency-Key': 'key-1', 'Origin': 'https://sfss.example', 'X-SFSS-CSRF': '1'}), 403)
        self.assertFalse(self.repository.calls)

    def test_strict_body_and_validation_are_safe(self):
        invalid = [{**self.body, field: 'cert-blue'} for field in
                   ('source_zone_id', 'gateway_id', 'owner_id', 'principal', 'token')]
        invalid += [{**self.body, 'size_bytes': value} for value in (True, '42', 1.5)]
        invalid += [{**self.body, 'filename': 123}, {'filename': 'secret-token'}]
        for body in invalid:
            with self.subTest(body=body):
                self.assert_error(self.client.post('/v2/transfers', headers=self.headers, json=body), 422)
        self.assert_error(self.client.post('/v2/transfers', headers=self.headers,
                          content='{"secret-token":'), 422)
        self.assertFalse(self.repository.calls)

    def test_idempotency_required_forwarded_and_repository_validates(self):
        self.assert_error(self.client.post('/v2/transfers', json=self.body,
                          headers={'Authorization': 'Bearer secret-token'}), 422)
        self.assertFalse(self.repository.calls)
        response = self.client.post('/v2/transfers', headers=self.headers, json=self.body)
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.json(), {'transfer': {'id': 'transfer-1'}, 'upload': {'id': 'upload-1'}})
        call = self.repository.calls[0][1]
        self.assertEqual(call['idempotency_key'], 'key-1')
        self.assertEqual(call['verified_certificate_identity'], 'cert-blue')
        self.assertEqual(call['principal'].id, 'alice')
        for key, value in self.body.items():
            self.assertEqual(call[key], value)
        self.repository.failure = InvalidRequest('/private/postgres secret-token cert-blue')
        self.assert_error(self.client.post('/v2/transfers', json=self.body,
            headers={**self.headers, 'Idempotency-Key': ''}), 400)

    def test_post_forwards_only_server_generated_request_id(self):
        claimed_id = str(uuid.uuid4())
        response = self.client.post('/v2/transfers', json=self.body,
            headers={**self.headers, 'X-Request-ID': claimed_id})
        self.assertEqual(response.status_code, 201)
        server_id = response.headers['x-request-id']
        self.assertEqual(str(uuid.UUID(server_id)), server_id)
        self.assertNotEqual(server_id, claimed_id)
        self.assertEqual(self.repository.calls[0][1]['request_id'], server_id)

    def test_channel_shape_and_repository_error_mapping(self):
        response = self.client.get('/v2/channels', headers=self.headers)
        self.assertEqual(response.json(), {'channels': [{'id': 'blue-green', 'destination_zone_id': 'green'}]})
        for error, status in ((AccessDenied, 403), (IdempotencyConflict, 409),
                              (LimitExceeded, 413), (PolicyUnavailable, 503),
                              (RepositoryUnavailable, 503), (RuntimeError, 500)):
            with self.subTest(error=error):
                self.repository.failure = error('/private/postgres secret-token cert-blue')
                self.assert_error(self.client.post('/v2/transfers', headers=self.headers, json=self.body), status)
                self.assert_error(self.client.get('/v2/channels', headers=self.headers), status)

    def test_no_login_docs_or_cors(self):
        for path in ('/docs', '/openapi.json', '/v2/login'):
            self.assert_error(self.client.get(path), 404)
        response = self.client.options('/v2/transfers', headers={'Origin': 'https://evil.example',
            'Access-Control-Request-Method': 'POST'})
        self.assert_error(response, 405)
        self.assertNotIn('access-control-allow-origin', response.headers)
        with self.assertRaises(ValueError):
            create_app(repository=self.repository, sessions=self.sessions, allowed_origins=('*',))


if __name__ == '__main__':
    unittest.main()
