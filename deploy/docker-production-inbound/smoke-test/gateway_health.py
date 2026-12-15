"""Zone health comes from gateway heartbeats: prove the whole chain against a real deployment.

Each zone gateway runs nginx plus a loop that requests its own in-container /__heartbeat every 30 seconds;
nginx forwards it through the blue ingress with the gateway's mTLS identity and the core records it. The
console shows the result through /v1/me. A local administrator is created here only to read that response; its synthetic password file is kept
(0600, inside the private fixture) for the scripts that follow and goes away with the fixture.
"""
import http.client
import json
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import time

from direction import ZONES, fixture


def verify(root, project, compose, override, env):
    root = Path(root)
    direction = fixture(root)                       # the deployment's direction: its portal names and the core's data directory
    hosts = direction['portal_hosts']
    values = dict(line.split('=', 1) for line in (root / 'answers.env').read_text().splitlines()
                  if line and not line.startswith('#'))
    dc = ['docker', 'compose', '--env-file', str(env), '-p', project, '-f', str(compose), '-f', str(override)]
    context = ssl.create_default_context(cafile=str(root / 'tls/clients/edge-ca.pem'))

    def run(args):
        result = subprocess.run([str(item) for item in args], text=True, capture_output=True)
        if result.returncode:
            raise RuntimeError(f'Operation failed: {result.stderr[-1500:]} {result.stdout[-500:]}')
        return result.stdout

    def https(hostname, port, method, path, body=None, headers=None):
        """One HTTPS request from the host through a published gateway port, verifying the fixture CA and name."""
        raw = b'' if body is None else json.dumps(body).encode()
        request = [f'{method} {path} HTTP/1.1', f'Host: {hostname}', 'Connection: close', 'Content-Length: ' + str(len(raw))]
        request += [f'{name}: {value}' for name, value in (headers or {}).items()]
        with socket.create_connection(('127.0.0.1', port), timeout=15) as plain:
            with context.wrap_socket(plain, server_hostname=hostname) as tls:
                tls.sendall(('\r\n'.join(request) + '\r\n\r\n').encode() + raw)
                response = http.client.HTTPResponse(tls)
                response.begin()
                payload = response.read()
                return response.status, payload, response.msg.get_all('Set-Cookie') or []

    def wait_core():
        deadline = time.monotonic() + 240
        while time.monotonic() < deadline:
            try:
                status, _, _ = https(hosts['admin'], int(values['ADMIN_PORT']), 'GET', '/ready')
                if status == 200:
                    return
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(3)
        raise RuntimeError('the core did not report ready through the admin portal')

    # 1. The heartbeat path is answered inside every zone gateway and is closed to the outside.
    answers = {}
    for zone in ZONES:
        output = run(dc + ['exec', '-T', zone, 'wget', '-q', '-O', '-', '--no-check-certificate',
                           'https://127.0.0.1:8443/__heartbeat'])
        answers[zone] = json.loads(output.strip())
        if answers[zone].get('status') != 'ok' or answers[zone].get('zone') != zone:
            raise RuntimeError(f'the {zone} gateway heartbeat did not reach the core: {output[:200]}')
        published = int(values[zone.upper() + '_PORT'])
        status, _, _ = https(hosts[zone], published, 'GET', '/__heartbeat')
        if status != 403:
            raise RuntimeError(f'the heartbeat path of the {zone} gateway is reachable from outside: HTTP {status}')
    print('PASS: every zone gateway heartbeat reaches the core with its own identity; the path is closed from outside', flush=True)

    # 2. The console reads "healthy" from those heartbeats. A local administrator is created only to call /v1/me.
    password = secrets.token_urlsafe(24)
    password_file = root / 'qa-admin-password'
    password_file.write_text(password + '\n')
    password_file.chmod(0o444)                       # read by UID 10001 inside a one-off container; fixture is private
    manager = [str(Path(__file__).resolve().parent.parent / 'manage.sh'), '--env', str(root / 'answers.env')]
    run(dc + ['stop', 'core'])                       # sfss-admin needs exclusive use of the data directory
    try:
        run(dc + ['run', '--rm', '--no-deps', '--volume', f'{password_file}:/qa/password:ro', '--entrypoint', 'sfss-admin', 'core',
                  'init-admin', '--data-dir', direction['data_dir'], '--password-file', '/qa/password'])
        # init-admin writes system_config (admin_initialized), which the configuration fingerprint covers:
        # in production the core refuses to start until the fingerprint is sealed again (as stack.sh admin-password does).
        run(manager + ['fingerprint'])
    finally:
        run(dc + ['up', '-d', 'core'])
    password_file.chmod(0o600)                       # kept for the scripts that follow; synthetic QA only, removed with the fixture
    wait_core()
    status, payload, cookies = https(hosts['admin'], int(values['ADMIN_PORT']), 'POST', '/v1/auth/login',
                                     {'username': 'admin', 'password': password})
    if status != 200 or not cookies:
        raise RuntimeError(f'the local administrator could not sign in at the management console: HTTP {status}')
    # Production issues an HttpOnly cookie session (never a bearer token); only the cookie pair is echoed back.
    cookie = '; '.join(item.split(';', 1)[0].strip() for item in cookies)
    deadline = time.monotonic() + 120
    health = {}
    while time.monotonic() < deadline:
        status, payload, _ = https(hosts['admin'], int(values['ADMIN_PORT']), 'GET', '/v1/me', headers={'Cookie': cookie})
        health = {zone['id']: zone['health'] for zone in json.loads(payload)['zones']}
        if all(item.get('status') == 'healthy' for item in health.values()):
            break
        time.sleep(5)
    unhealthy = {zone: item for zone, item in health.items() if item.get('status') != 'healthy'}
    if unhealthy:
        raise RuntimeError(f'zone health never became healthy through the console API: {unhealthy}')
    print('PASS: the console reports every zone healthy, read from gateway heartbeats', flush=True)


if __name__ == '__main__':
    verify(*sys.argv[1:])
