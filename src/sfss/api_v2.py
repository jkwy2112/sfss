"""Optional V2 ASGI boundary; trusted ingress and human sessions are injected.

This module neither implements mTLS nor starts a listener. Deployments must supply
a resolver backed by authenticated ingress, not by client-controlled headers.
"""

import logging
import re
import tempfile
import uuid

from fastapi import Depends, FastAPI, Header, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException
from starlette.requests import ClientDisconnect

from .auth_sso import SSOError
from .pg_transfers import PART_SIZE, TransferError
from .v2_ingress import IdentityRejected, IngressRefused
from .zone_policy import ZoneAccessDenied


logger = logging.getLogger(__name__)


class TransferRequest(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)

    destination_zone_id: StrictStr
    filename: StrictStr
    size_bytes: StrictInt
    purpose: StrictStr


class APIError(Exception):
    def __init__(self, status, code, message):
        self.status = status
        self.code = code
        self.message = message


class CompleteRequest(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)

    sha256: StrictStr


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=256)


def create_app(*, repository, sessions, resolve_gateway=None, auth_backend='local',
               allowed_origins=(), upload_service=None, download_service=None,
               approval_service=None, resolve_approval_relay=None,
               identity_adapter=None, cookie_name='sfss_v2_session',
               cookie_secure=True, cookie_samesite='lax', service_tokens=None,
               browser_oidc=None) -> FastAPI:
    """Build the human-session V2 API.

    登录（POST /v2/sessions）仅在装配了受信入口（resolve_gateway）与身份
    适配器（identity_adapter，见 v2_ingress）后可用；口令验证永远发生在
    服务端，浏览器自报主体不接受。Cookie 绑定区域会话（Secure、HttpOnly、
    SameSite、Path），令牌明文不进响应体。

    Bearer 凭据优先尝试服务令牌（service_tokens，pg_service_tokens），
    失败后回落人类会话令牌；服务令牌永不使用 Cookie，也不参与 CSRF 流程。
    """
    origins = frozenset(allowed_origins)
    if '*' in origins:
        raise ValueError('wildcard origins are not allowed')
    if browser_oidc is not None and (identity_adapter is not None or not cookie_secure
                                     or auth_backend != 'oidc' or resolve_gateway is None):
        raise ValueError('OIDC requires trusted ingress, a secure cookie and no password adapter')
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)

    def error_response(request, status, code, message):
        return JSONResponse(status_code=status, content={
            'error': {'code': code, 'message': message},
            'request_id': request.state.request_id,
        })

    class RequestBoundary:
        def __init__(self, app):
            self.app = app

        async def __call__(self, scope, receive, send):
            if scope['type'] != 'http':
                return await self.app(scope, receive, send)
            scope.setdefault('state', {})['request_id'] = str(uuid.uuid4())
            request_id = scope['state']['request_id']
            started = False

            async def boundary_send(message):
                nonlocal started
                if message['type'] == 'http.response.start':
                    started = True
                    headers = [(k, v) for k, v in message.get('headers', [])
                               if k.lower() not in {b'x-request-id', b'cache-control'}]
                    message = {**message, 'headers': headers + [
                        (b'x-request-id', request_id.encode()), (b'cache-control', b'no-store')]}
                await send(message)

            try:
                await self.app(scope, receive, boundary_send)
            except Exception as exc:
                logger.error('V2 unexpected failure type=%s request_id=%s',
                             type(exc).__name__, request_id)
                if started:
                    raise RuntimeError('V2 response interrupted') from None
                await error_response(Request(scope), 500, 'internal_error',
                                     'Internal server error')(scope, receive, boundary_send)

    app.add_middleware(RequestBoundary)

    @app.exception_handler(APIError)
    async def api_error(request, exc):
        return error_response(request, exc.status, exc.code, exc.message)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, exc):
        return error_response(request, 422, 'invalid_request', 'Invalid request')

    @app.exception_handler(HTTPException)
    async def http_error(request, exc):
        return error_response(request, exc.status_code, 'http_error',
                              'Request could not be processed')

    @app.exception_handler(TransferError)
    async def repository_error(request, exc):
        messages = {400: 'Invalid transfer request', 401: 'Authentication required', 403: 'Access denied',
                    404: 'Upload unavailable', 422: 'Invalid upload request',
                    409: 'Idempotency conflict', 413: 'Transfer limit exceeded',
                    503: 'Service unavailable'}
        # Only the repository's declared public error taxonomy is exposed.
        if exc.status not in messages:
            return error_response(request, 500, 'internal_error',
                                  'Internal server error')
        return error_response(request, exc.status, exc.code, messages[exc.status])

    @app.exception_handler(ZoneAccessDenied)
    async def zone_error(request, exc):
        return error_response(request, 403, 'access_denied', 'Access denied')

    def authenticate(request: Request):
        if resolve_gateway is None:
            raise APIError(503, 'ingress_unavailable', 'Trusted ingress unavailable')
        identity = resolve_gateway(request)
        if not isinstance(identity, str) or not identity.strip():
            raise APIError(403, 'access_denied', 'Trusted ingress required')
        authorization = request.headers.getlist('authorization')
        cookie_present = cookie_name in request.cookies
        if len(authorization) > 1 or (authorization and cookie_present):
            raise APIError(400, 'ambiguous_credentials', 'Ambiguous credentials')
        if authorization:
            parts = authorization[0].split()
            if len(parts) != 2 or parts[0].lower() != 'bearer':
                raise APIError(401, 'authentication_failed', 'Authentication required')
            token = parts[1]
        else:
            token = request.cookies.get(cookie_name)
        if not token:
            raise APIError(401, 'authentication_failed', 'Authentication required')
        request.state.v2_session_token = token
        if cookie_present and request.method not in {'GET', 'HEAD', 'OPTIONS'}:
            origin = request.headers.get('origin')
            if (not origin or origin == 'null' or origin not in origins
                    or request.headers.get('x-sfss-csrf') != '1'):
                raise APIError(403, 'csrf_rejected', 'Origin and CSRF check required')
        if authorization and service_tokens is not None:
            # Bearer 优先按服务令牌认证：区域绑定 + channel_grant 实时作用域。
            try:
                principal = service_tokens.authenticate(
                    token=token, verified_certificate_identity=identity)
                if principal.kind != 'service' or not principal.enabled:
                    raise ValueError('not an enabled service token principal')
                return principal, identity
            except APIError:
                raise
            except Exception:
                pass  # 回落为人类会话令牌
        try:
            principal = sessions.authenticate_human(
                token=token, verified_certificate_identity=identity,
                auth_backend=auth_backend)
            if principal.kind != 'human' or not principal.enabled:
                raise ValueError('not an enabled human session')
        except Exception as exc:
            logger.warning('V2 authentication failure type=%s request_id=%s',
                           type(exc).__name__, request.state.request_id)
            raise APIError(401, 'authentication_failed',
                           'Authentication required') from None
        return principal, identity

    @app.post('/v2/integrations/approval/callback')
    async def approval_callback(request: Request):
        if approval_service is None or resolve_approval_relay is None or not approval_service.configured():
            raise APIError(503, 'approval_unavailable', 'Approval relay unavailable')
        relay_id = resolve_approval_relay(request)
        if not isinstance(relay_id, str) or relay_id != approval_service.relay_id:
            raise APIError(401, 'approval_unauthorized', 'Trusted relay required')
        fields = {}
        for name in ('x-sfss-approval-timestamp', 'x-sfss-approval-nonce', 'x-sfss-approval-signature'):
            values = request.headers.getlist(name)
            if len(values) != 1:
                raise APIError(400, 'approval_invalid', 'Single approval headers required')
            fields[name] = values[0]
        if 'transfer-encoding' in request.headers:
            raise APIError(400, 'approval_invalid', 'Transfer encoding not supported')
        types = request.headers.getlist('content-type')
        if len(types) != 1 or types[0].lower() != 'application/json':
            raise APIError(415, 'approval_invalid', 'Application/json required')
        lengths = request.headers.getlist('content-length')
        if (len(lengths) != 1 or re.fullmatch(r'[0-9]{1,8}', lengths[0]) is None):
            raise APIError(400, 'approval_invalid', 'Single Content-Length required')
        length = int(lengths[0])
        if length > approval_service.MAX_BODY:
            raise APIError(413, 'approval_limit', 'Approval payload too large')
        data = bytearray()
        try:
            async for chunk in request.stream():
                if len(data) + len(chunk) > length:
                    raise APIError(400, 'approval_invalid', 'Approval body length mismatch')
                data.extend(chunk)
        except ClientDisconnect:
            raise APIError(400, 'approval_invalid', 'Approval request interrupted') from None
        if len(data) != length:
            raise APIError(400, 'approval_invalid', 'Approval body length mismatch')
        return await run_in_threadpool(approval_service.callback,
            verified_relay_id=relay_id, body=bytes(data),
            timestamp=fields['x-sfss-approval-timestamp'], nonce=fields['x-sfss-approval-nonce'],
            signature=fields['x-sfss-approval-signature'], request_id=request.state.request_id)

    @app.post('/v2/sessions', status_code=201)
    async def login(request: Request, body: LoginRequest):
        """受信入口 + 身份适配器登录：签发区域绑定的 HttpOnly Cookie 会话。

        口令验证只发生在服务端身份适配器；principal 由 external_subject 映射，
        浏览器自报主体不接受。令牌明文不进响应体。
        """
        if resolve_gateway is None:
            raise APIError(503, 'ingress_unavailable', 'Trusted ingress unavailable')
        identity = resolve_gateway(request)
        if not isinstance(identity, str) or not identity.strip():
            raise APIError(403, 'access_denied', 'Trusted ingress required')
        if identity_adapter is None:
            raise APIError(503, 'login_unavailable', 'Identity adapter unavailable')

        def issue():
            try:
                external_subject, display_name = identity_adapter.authenticate(
                    body.username, body.password)
            except IdentityRejected:
                logger.warning('V2 login rejected request_id=%s', request.state.request_id)
                raise APIError(401, 'authentication_failed', 'Authentication required') from None
            except IngressRefused:
                raise APIError(503, 'identity_adapter_unavailable', 'Identity adapter unavailable') from None
            principal_id = sessions.ensure_human_principal(
                external_subject=external_subject, display_name=display_name)
            return sessions.issue_authenticated_human(
                principal_id=principal_id,
                verified_certificate_identity=identity,
                auth_backend=auth_backend)

        token = await run_in_threadpool(issue)
        response = JSONResponse(status_code=201, content={'status': 'authenticated'})
        response.set_cookie(cookie_name, token, secure=cookie_secure, httponly=True,
                            samesite=cookie_samesite, path='/')
        return response

    if browser_oidc is not None:
        def oidc_context(request):
            gateway = resolve_gateway(request)
            hosts = request.headers.getlist('host')
            if not gateway or len(hosts) != 1:
                raise APIError(403, 'access_denied', 'Trusted ingress required')
            try:
                return gateway, browser_oidc.redirect_uri(hosts[0])
            except (KeyError, ValueError):
                raise APIError(403, 'access_denied', 'Portal not configured') from None

        @app.get('/v2/sessions/sso/login')
        def oidc_login(request: Request):
            gateway, redirect_uri = oidc_context(request)
            try:
                location, binding = browser_oidc.start(gateway, redirect_uri)
            except (SSOError, OSError, ValueError, TypeError):
                raise APIError(503, 'identity_adapter_unavailable', 'Identity adapter unavailable') from None
            response = RedirectResponse(location, status_code=302, headers={'Referrer-Policy': 'no-referrer'})
            response.set_cookie(browser_oidc.cookie_name, binding, secure=True, httponly=True,
                                samesite='lax', path='/', max_age=browser_oidc.ttl)
            return response

        @app.get(browser_oidc.callback_path)
        def oidc_callback(request: Request):
            gateway, redirect_uri = oidc_context(request)
            query = request.query_params
            if ('error' in query or len(query.getlist('state')) != 1
                    or len(query.getlist('code')) != 1 or len(query['code']) > 4096):
                raise APIError(401, 'authentication_failed', 'Authentication required')
            try:
                subject, display = browser_oidc.finish(
                    gateway, redirect_uri, query['state'], request.cookies.get(browser_oidc.cookie_name),
                    query['code'])
            except (SSOError, OSError, ValueError, TypeError):
                raise APIError(401, 'authentication_failed', 'Authentication required') from None
            principal_id = sessions.ensure_human_principal(external_subject=subject, display_name=display)
            token = sessions.issue_authenticated_human(principal_id=principal_id,
                                                      verified_certificate_identity=gateway,
                                                      auth_backend=auth_backend)
            response = RedirectResponse('/v2/context', status_code=303,
                                        headers={'Referrer-Policy': 'no-referrer'})
            response.set_cookie(cookie_name, token, secure=True, httponly=True,
                                samesite=cookie_samesite, path='/')
            response.delete_cookie(browser_oidc.cookie_name, path='/', secure=True, httponly=True, samesite='lax')
            return response

    @app.delete('/v2/sessions')
    async def logout(request: Request, auth=Depends(authenticate)):
        principal, identity = auth
        token = getattr(request.state, 'v2_session_token', '')

        def revoke():
            sessions.revoke(token=token, verified_certificate_identity=identity,
                            auth_backend=auth_backend)

        await run_in_threadpool(revoke)
        response = JSONResponse({'status': 'revoked'})
        response.delete_cookie(cookie_name, path='/', secure=cookie_secure,
                               httponly=True, samesite=cookie_samesite)
        return response

    @app.get('/v2/context')
    def context(auth=Depends(authenticate)):
        principal, _ = auth
        return {'principal': {'id': principal.id, 'kind': principal.kind},
                'zone_id': principal.session_zone_id}

    @app.get('/v2/channels')
    def channels(auth=Depends(authenticate)):
        principal, identity = auth
        return {'channels': repository.list_channels(principal, identity)}

    @app.post('/v2/transfers', status_code=201)
    def transfers(request: Request, body: TransferRequest, auth=Depends(authenticate),
                  idempotency_key: str = Header(..., alias='Idempotency-Key')):
        principal, identity = auth
        return repository.create_transfer(
            principal=principal, verified_certificate_identity=identity,
            destination_zone_id=body.destination_zone_id, filename=body.filename,
            size_bytes=body.size_bytes, purpose=body.purpose,
            idempotency_key=idempotency_key, request_id=request.state.request_id)

    @app.get('/v2/transfers/{transfer_id}/content')
    def download_content(request: Request, transfer_id: str, auth=Depends(authenticate)):
        if download_service is None:
            raise APIError(503, 'download_unavailable', 'Download service unavailable')
        if 'range' in request.headers:
            raise APIError(400, 'range_unsupported', 'Range requests are not supported')
        principal, identity = auth
        return download_service.response(principal, identity, transfer_id, request.state.request_id)

    def require_upload_service():
        if upload_service is None:
            raise APIError(503, 'upload_unavailable', 'Upload service unavailable')
        return upload_service

    @app.get('/v2/uploads/{upload_id}')
    def describe_upload(upload_id: str, auth=Depends(authenticate)):
        principal, identity = auth
        return require_upload_service().describe(principal, identity, upload_id)

    @app.put('/v2/uploads/{upload_id}/parts/{part_number}')
    async def put_upload_part(request: Request, upload_id: str, part_number: str,
                              auth=Depends(authenticate)):
        principal, identity = auth
        service = require_upload_service()
        # Authorize before consuming even the first byte of the request body.
        metadata = await run_in_threadpool(service.describe, principal, identity, upload_id)
        upload, transfer = metadata['upload'], metadata['transfer']
        if upload['state'] != 'uploading':
            raise APIError(409, 'upload_conflict', 'Upload is not writable')
        if (re.fullmatch('[0-9]+', part_number) is None or len(part_number) > 10
                or not 1 <= int(part_number) <= upload['part_count']):
            raise APIError(422, 'invalid_request', 'Invalid part number')
        number = int(part_number)
        exact_size = min(upload['part_size'],
                         transfer['size_bytes'] - (number - 1) * upload['part_size'])
        if not 0 < exact_size <= PART_SIZE:
            raise APIError(413, 'upload_limit', 'Part exceeds upload limit')
        if 'transfer-encoding' in request.headers:
            raise APIError(400, 'invalid_request', 'Transfer encoding is not supported')
        lengths = request.headers.getlist('content-length')
        if not lengths:
            raise APIError(411, 'length_required', 'Content-Length required')
        if len(lengths) != 1 or re.fullmatch('[0-9]+', lengths[0]) is None:
            raise APIError(400, 'invalid_request', 'Invalid Content-Length')
        # Avoid converting attacker-sized decimal strings to Python integers.
        decimal = lengths[0].lstrip('0') or '0'
        if len(decimal) > len(str(PART_SIZE)) or int(decimal) > PART_SIZE:
            raise APIError(413, 'upload_limit', 'Part exceeds upload limit')
        length = int(decimal)
        if length != exact_size:
            raise APIError(422, 'invalid_request', 'Part size does not match plan')
        types = request.headers.getlist('content-type')
        if len(types) != 1 or types[0].lower() != 'application/octet-stream':
            raise APIError(415, 'unsupported_media_type', 'Application/octet-stream required')
        hashes = request.headers.getlist('x-part-sha256')
        if len(hashes) != 1 or re.fullmatch('[0-9a-f]{64}', hashes[0]) is None:
            raise APIError(422, 'invalid_request', 'Valid part SHA-256 required')
        stream = tempfile.SpooledTemporaryFile(max_size=1024 * 1024, mode='w+b')
        try:
            received = 0
            try:
                async for chunk in request.stream():
                    received += len(chunk)
                    if received > length:
                        raise APIError(413, 'upload_limit', 'Part exceeds planned size')
                    await run_in_threadpool(stream.write, chunk)
            except ClientDisconnect:
                raise APIError(400, 'invalid_request', 'Upload interrupted') from None
            if received != length:
                raise APIError(422, 'invalid_request', 'Part size does not match plan')
            stream.seek(0)
            # Await the reader before closing its temporary file, including on errors.
            return await run_in_threadpool(
                service.put_part, principal, identity, upload_id, number, stream,
                size_bytes=length, expected_sha256=hashes[0],
                request_id=request.state.request_id)
        finally:
            stream.close()

    @app.post('/v2/uploads/{upload_id}/complete')
    async def complete_upload(request: Request, upload_id: str, auth=Depends(authenticate)):
        principal, identity = auth
        service = require_upload_service()
        # Manual bounded parsing ensures authentication/CSRF precede body reads.
        data = bytearray()
        try:
            async for chunk in request.stream():
                if len(data) + len(chunk) > 4096:
                    raise APIError(413, 'upload_limit', 'Completion request too large')
                data.extend(chunk)
        except ClientDisconnect:
            raise APIError(400, 'invalid_request', 'Upload interrupted') from None
        try:
            body = CompleteRequest.model_validate_json(data)
        except ValidationError:
            raise APIError(422, 'invalid_request', 'Invalid completion request') from None
        if re.fullmatch('[0-9a-f]{64}', body.sha256) is None:
            raise APIError(422, 'invalid_request', 'Valid SHA-256 required')
        return await run_in_threadpool(
            service.complete, principal, identity, upload_id,
            expected_sha256=body.sha256, request_id=request.state.request_id)

    return app
