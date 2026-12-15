"""Exercise the host-only network access policy against a real deployment.

The record lives in the database and the console can only display it. It is written by the deployment
tooling on the host (``stack.sh set-access-policy``, which drives the ``manage.sh`` steps used here:
stop → write the record and re-render → reseal the fingerprint → start).
"""
import http.client
import ipaddress
import json
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import time
import uuid

from direction import fixture


def verify(root, project, compose, override, env):
    root = Path(root)
    admin_host = fixture(root)['portal_hosts']['admin']
    values = dict(line.split('=', 1) for line in (root / 'answers.env').read_text().splitlines()
                  if line and not line.startswith('#'))
    dc = ['docker', 'compose', '--env-file', str(env), '-p', project, '-f', str(compose), '-f', str(override)]
    manager = [str(Path(__file__).resolve().parent.parent / 'manage.sh'), '--env', str(root / 'answers.env')]
    config = root / 'state/config'

    def run(args):
        result = subprocess.run([str(item) for item in args], text=True, capture_output=True)
        if result.returncode:
            raise RuntimeError(f'Operation failed: {result.stderr[-1500:]} {result.stdout[-500:]}')
        return result.stdout

    def manage(command, *arguments):
        return json.loads([line for line in run(manager + [command, *arguments]).splitlines() if line.startswith('{')][-1])

    def gateway_allows():
        # 只统计服务器级别的放行规则（缩进 4 格）；location 里的 allow 属于别的用途，例如只对容器内部开放的心跳路径。
        return sorted(re.findall(r'(?m)^ {0,4}allow ([^;]+);', (config / 'admin.conf').read_text()))

    def core_sources():
        lines = (config / 'core.env').read_text().splitlines()
        return dict(line.split('=', 1) for line in lines)['SFSS_ADMIN_SOURCE_CIDRS'].split(',')

    def wait_ready():
        """宿主机（127.0.0.1）仍在白名单里：管理门户必须像以前一样可达并报告就绪。"""
        context = ssl.create_default_context(cafile=str(root / 'tls/clients/edge-ca.pem'))
        hostname = admin_host
        deadline = time.monotonic() + 420
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(('127.0.0.1', int(values['ADMIN_PORT'])), timeout=10) as raw:
                    with context.wrap_socket(raw, server_hostname=hostname) as conn:
                        conn.sendall(f'GET /ready HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n'.encode())
                        response = http.client.HTTPResponse(conn)
                        response.begin()
                        response.read()
                        if response.status == 200:
                            return
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(3)
        raise RuntimeError('the admin portal did not report ready after the access policy change')

    def change(policy_arguments):
        """与 stack.sh set-access-policy 相同的步骤：停服 → 写入数据库并重新渲染 → 重新封存指纹 → 启动。"""
        run(dc + ['stop'])
        result = manage('set-access-policy', *policy_arguments)
        audit = root / f'audit-access-{uuid.uuid4().hex[:8]}.jsonl'      # 审计导出要求核心停止：趁现在导出
        manage('export-audit', '--output', str(audit))
        manage('fingerprint')
        run(dc + ['up', '-d'])
        wait_ready()
        events = [json.loads(line)['event'] for line in audit.read_text().splitlines() if line.strip()]
        return result, events

    def matches(networks):
        record = manage('show-access-policy')
        return (record.get('recorded') is True and record['management_source_cidrs'] == networks
                and gateway_allows() == sorted(networks) and core_sources() == networks)

    expected = [str(ipaddress.ip_network(value.strip())) for value in values['SFSS_ADMIN_SOURCE_CIDRS'].split(',')]
    if not matches(expected):
        raise RuntimeError('initialize did not record the answers as the access policy, '
                           f'or the gateways were not rendered from it: {manage("show-access-policy")} {gateway_allows()}')
    print('PASS: deploy recorded the access policy in the database; admin gateway and core were rendered from it', flush=True)

    extra = '10.255.255.0/24'
    result, events = change(['--management-cidrs', ','.join(expected + [extra])])
    if not matches(expected + [extra]):
        raise RuntimeError(f'the change was not written to the database and re-rendered: {result}')
    if f'        {extra} 1;' not in (config / 'landing.conf').read_text():
        raise RuntimeError('the landing entry was not re-rendered from the database record')
    updates = [event for event in events if event['action'] == 'admin.access_policy.updated']
    if len(updates) != 1 or json.loads(updates[0]['details'])['after']['management_source_cidrs'] != expected + [extra] \
            or json.loads(updates[0]['details'])['before']['management_source_cidrs'] != expected:
        raise RuntimeError('the access policy change is missing from the tamper-evident audit log')
    if not any(event['action'] == 'admin.access_policy.initialized' for event in events):
        raise RuntimeError('the initial access policy recorded by deploy is missing from the audit log')
    print('PASS: set-access-policy wrote the database record, re-rendered every gateway, resealed and restarted; audited', flush=True)

    change(['--management-cidrs', ','.join(expected)])
    if not matches(expected):
        raise RuntimeError('restoring the original access policy did not bring the rendered configuration back')
    print('PASS: the access policy was restored through the same command', flush=True)


if __name__ == '__main__':
    verify(*sys.argv[1:])
