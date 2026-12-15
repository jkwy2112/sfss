"""Verify published HTTPS portals and exercise offline backup/restore."""
import hashlib
import http.client
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import uuid

from direction import LANDING_HOST, fixture


def verify(root, project, compose, override, env):
    root = Path(root)
    hosts = fixture(root)['portal_hosts']           # the portal names follow the deployment's direction
    values = dict(line.split('=', 1) for line in (root / 'answers.env').read_text().splitlines() if line and not line.startswith('#'))
    context = ssl.create_default_context(cafile=str(root / 'tls/clients/edge-ca.pem'))

    def portal_page(zone, path):
        """(HTTP status, body) of one request to a zone portal through its published port."""
        hostname = hosts[zone]
        with socket.create_connection(('127.0.0.1', int(values[zone.upper() + '_PORT'])), timeout=15) as raw:
            with context.wrap_socket(raw, server_hostname=hostname) as conn:
                conn.sendall(f'GET {path} HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n'.encode())
                response = http.client.HTTPResponse(conn)
                response.begin()
                return response.status, response.read()

    for zone in ('green', 'red', 'admin'):
        # 页面在门户自己域名加端口的根路径上，带着网关断言的门户；按门户名区分的路径不再提供。
        status, page = portal_page(zone, '/')
        if status != 200 or f'<meta name="sfss-portal" content="{zone}">'.encode() not in page:
            raise RuntimeError(f'Host {zone} portal does not serve its page at / with its portal marker (HTTP {status})')
        status, _ = portal_page(zone, f'/{zone}')
        if status != 404:
            raise RuntimeError(f'Host {zone} portal still answers at /{zone} (HTTP {status})')
        print(f'PASS: host published {zone} HTTPS portal with verified CA and hostname (page at /, portal marker {zone})', flush=True)
    # 统一入口：证书与域名可验证；本机来源不属于任何区域网段，根路径必须被拒绝（403）。
    with socket.create_connection(('127.0.0.1', int(values['LANDING_PORT'])), timeout=15) as raw:
        with context.wrap_socket(raw, server_hostname=LANDING_HOST) as conn:
            conn.sendall(f'GET / HTTP/1.1\r\nHost: {LANDING_HOST}\r\nConnection: close\r\n\r\n'.encode())
            response = http.client.HTTPResponse(conn)
            response.begin()
            if response.status != 403:
                raise RuntimeError(f'Host landing entry returned {response.status} for an unknown source network')
            response.read()
    print('PASS: host published landing HTTPS entry with verified CA; unknown source refused with 403', flush=True)
    dc = ['docker', 'compose', '--env-file', str(env), '-p', project, '-f', str(compose), '-f', str(override)]
    manager = [str(Path(__file__).resolve().parent.parent / 'manage.sh'), '--env', str(root / 'answers.env')]
    def run(args):
        result = subprocess.run(args, text=True, capture_output=True)
        if result.returncode:
            raise RuntimeError(f'Operation {args[-1]} failed: {result.stderr[-2000:]} {result.stdout[-2000:]}')
        return result.stdout
    run(dc + ['stop', 'core'])
    try:
        suffix = uuid.uuid4().hex[:8]
        archive = root / f'backup-{suffix}.tar'
        backup = json.loads(run(manager + ['backup', '--output', str(archive)]))
        with archive.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        if backup['sha256'] != digest:
            raise RuntimeError('Backup digest mismatch')
        audit = json.loads(run(manager + ['export-audit', '--output', str(root / f'audit-{suffix}.jsonl')]))
        restored = json.loads(run(manager + ['restore', '--archive', str(archive), '--expected-sha256', digest,
                                            '--output', str(root / f'restore-{suffix}')]))
        (root / 'operations-result.json').write_text(json.dumps({'backup': backup, 'audit': audit, 'restore': restored}, indent=2))
        (root / 'operations-result.json').chmod(0o600)
        print('PASS: offline backup SHA256, audit export and isolated restore integrity verification', flush=True)
    finally:
        run(dc + ['up', '-d', 'core'])


if __name__ == '__main__':
    verify(*sys.argv[1:])
