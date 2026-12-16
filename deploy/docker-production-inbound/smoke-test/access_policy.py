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
    hosts = fixture(root)['portal_hosts']
    admin_host = hosts['admin']
    values = dict(line.split('=', 1) for line in (root / 'answers.env').read_text().splitlines()
                  if line and not line.startswith('#'))
    portal_sources = json.loads((root / 'qa.json').read_text())['portal_sources']   # 夹具客户端在各自网络上的地址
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

    # ---- 门户访问来源白名单：由区域网关执行，与上面的管理来源是同一记录里的另外两个名单 ----
    def portal_block(role):
        """网关配置里的门户名单（allow 的顺序保留）；没有限制时返回 None。"""
        text = (config / f'{role}.conf').read_text()
        if '# 门户访问来源白名单' not in text:
            return None
        start = text.index('# 门户访问来源白名单')
        block = text[start:text.index('deny all;', start)]
        if not start < text.index('\n    location '):
            raise RuntimeError(f'the portal allowlist of the {role} gateway is not at server level: {block}')
        return re.findall(r'allow ([^;]+);', block)

    def expected_portal_block(listed):
        # 名单在前，服务器自己的地址在后（发布地址、网桥网关、回环），供健康检查、部署验证和本机的 status 使用；
        # 与名单重复或彼此重复的地址只写一次（夹具的发布地址就是回环地址）。
        own = [str(ipaddress.ip_network(values['BIND_ADDRESS'] + '/32')),
               str(ipaddress.ip_network(values['GATEWAY_SUBNET'])[1]) + '/32', '127.0.0.1/32']
        return listed + [address for index, address in enumerate(own) if address not in listed and address not in own[:index]]

    def fetch(zone, url):
        """夹具客户端容器里的一次 GET，返回状态码。"""
        result = subprocess.run(dc + ['exec', '-T', 'qa-' + zone, 'python3', '/qa/client.py'],
                                input=json.dumps({'url': url}), text=True, capture_output=True)
        if result.returncode:
            raise RuntimeError(f'{zone} transport failed: {(result.stderr.strip().splitlines() or [""])[-1][:200]}')
        return json.loads(result.stdout)['status']

    def from_host(zone, path='/health'):
        """服务器自己（宿主机）经发布端口访问门户，返回状态码：门户名单不为空时它也必须照常可达。"""
        hostname = hosts[zone]
        context = ssl.create_default_context(cafile=str(root / 'tls/clients/edge-ca.pem'))
        with socket.create_connection(('127.0.0.1', int(values[zone.upper() + '_PORT'])), timeout=10) as raw:
            with context.wrap_socket(raw, server_hostname=hostname) as conn:
                conn.sendall(f'GET {path} HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n'.encode())
                response = http.client.HTTPResponse(conn)
                response.begin()
                response.read()
                return response.status

    def portal_statuses():
        """三个视角 × 两个门户：(本区客户端, 另一区客户端, 服务器自己) → 状态码。"""
        return {(zone, view): status for zone in ('green', 'red')
                for view, status in (('own', fetch(zone, f'https://{hosts[zone]}:8443/health')),
                                     ('other', fetch('red' if zone == 'green' else 'green', f'https://{hosts[zone]}:8443/health')),
                                     ('host', from_host(zone)))}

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

    def mismatch(networks, portals):
        """数据库记录与渲染进配置的值不一致时，返回第一处不一致（带实际观测值和期望值）；一致时返回 None。

        管理来源看三处（数据库记录、管理网关、核心配置），两个门户名单看两处（数据库记录、区域网关）。
        """
        record = manage('show-access-policy')
        pairs = [('recorded in the database', record.get('recorded'), True),
                 ('management networks in the record', record.get('management_source_cidrs'), networks),
                 ('management networks on the admin gateway', gateway_allows(), sorted(networks)),
                 ('management networks in the core configuration', core_sources(), networks)]
        for role in ('green', 'red'):
            wanted = [str(ipaddress.ip_network(value)) for value in portals[role]]
            pairs += [(f'{role} portal list in the record', record.get(role + '_portal_cidrs') or [], wanted),
                      (f'{role} portal list rendered into the {role} gateway', portal_block(role),
                       expected_portal_block(wanted) if wanted else None)]
        return next((f'{label}: observed {observed!r}, expected {expected!r}'
                     for label, observed, expected in pairs if observed != expected), None)

    unrestricted = {'green': [], 'red': []}
    expected = [str(ipaddress.ip_network(value.strip())) for value in values['SFSS_ADMIN_SOURCE_CIDRS'].split(',')]
    problem = mismatch(expected, unrestricted)
    if problem:
        raise RuntimeError('initialize did not record the answers as the access policy, '
                           f'or the gateways were not rendered from it: {problem}')
    baseline = portal_statuses()
    if set(baseline.values()) != {200}:
        raise RuntimeError(f'no portal list is set, so every viewer must reach both portals: {baseline}')
    print('PASS: deploy recorded the access policy in the database; admin gateway and core were rendered from it; '
          'both portals are open to every network', flush=True)

    extra = '10.255.255.0/24'
    portals = {role: [portal_sources[role] + '/32'] for role in ('green', 'red')}
    result, events = change(['--management-cidrs', ','.join(expected + [extra]),
                             '--green-portal-cidrs', portals['green'][0], '--red-portal-cidrs', portals['red'][0]])
    problem = mismatch(expected + [extra], portals)
    if problem:
        raise RuntimeError(f'the change was not written to the database and re-rendered: {problem}; command result: {result}')
    if f'        {extra} 1;' not in (config / 'landing.conf').read_text():
        raise RuntimeError('the landing entry was not re-rendered from the database record')
    updates = [event for event in events if event['action'] == 'admin.access_policy.updated']
    after, before = json.loads(updates[0]['details'])['after'], json.loads(updates[0]['details'])['before']
    if len(updates) != 1 or after['management_source_cidrs'] != expected + [extra] or before['management_source_cidrs'] != expected:
        raise RuntimeError('the access policy change is missing from the tamper-evident audit log')
    if not any(event['action'] == 'admin.access_policy.initialized' for event in events):
        raise RuntimeError('the initial access policy recorded by deploy is missing from the audit log')
    print('PASS: set-access-policy wrote the database record, re-rendered every gateway, resealed and restarted; audited', flush=True)

    # 门户名单：只有本区的客户端和服务器自己能打开这个门户；另一区的客户端在区域网关得到 403（页面和接口都一样）。
    restricted = portal_statuses()
    expected_statuses = {**{(zone, 'own'): 200 for zone in ('green', 'red')}, **{(zone, 'other'): 403 for zone in ('green', 'red')},
                         **{(zone, 'host'): 200 for zone in ('green', 'red')}}
    if restricted != expected_statuses:
        raise RuntimeError(f'portal source lists must admit only their own networks and the server itself: {restricted}')
    for zone, other in (('green', 'red'), ('red', 'green')):
        for path in ('/', '/v1/me', '/app.js'):
            if fetch(other, f'https://{hosts[zone]}:8443{path}') != 403:
                raise RuntimeError(f'the {zone} portal still serves {path} to a network outside its source list')
    if after.get('green_portal_cidrs') != portals['green'] or after.get('red_portal_cidrs') != portals['red'] \
            or before.get('green_portal_cidrs') != [] or before.get('red_portal_cidrs') != []:
        raise RuntimeError(f'the portal source lists are missing from the audited change: {before} -> {after}')
    print('PASS: each portal admits only its own source network and the server itself; other networks get 403 at the zone gateway; audited',
          flush=True)

    change(['--management-cidrs', ','.join(expected), '--green-portal-cidrs', '', '--red-portal-cidrs', ''])
    problem = mismatch(expected, unrestricted)
    if problem:
        raise RuntimeError(f'restoring the original access policy did not bring the rendered configuration back: {problem}')
    if set(portal_statuses().values()) != {200}:
        raise RuntimeError('emptying the portal source lists must lift the restriction')
    print('PASS: the access policy was restored through the same command; an empty portal list lifts the restriction', flush=True)


if __name__ == '__main__':
    verify(*sys.argv[1:])
