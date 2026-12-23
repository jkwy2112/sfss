"""The in-platform approval workflow against a real deployment: console configuration and the SMTP password.

What has to work in every deployment is exercised for real:

* the management console reads and saves the workflow definition through the admin gateway, with a cookie
  session exactly as a browser does; the approval entrances are as the core decides them (only the portal an approved
  outbound file lands at may handle approvals; the submitting portal never may — flow.py exercises the rule);
* ``manage.sh smtp-password`` (what ``stack.sh smtp-password`` drives) stores the password through a one-off
  container into the private directory: the core reports the file without a restart, the configuration seal is
  untouched (preflight passes with no ``fingerprint`` in between) and the password appears nowhere else;
* a bad password is refused and leaves the stored one unchanged.

What the zone gateways route follows the deployment direction (direction.py): a deployment without outbound has no
approver path at all (404 from the gateways); an outbound or bidirectional deployment forwards them to the core,
which asks for a session (401) — that only the current level's approver may decide is the core's rule, exercised by
flow.py. flow.py also leaves the transfer it had approved and the one-level workflow it was approved under on an
outbound deployment (nothing with ``--skip-identity``): the console shows them, and the stage puts that workflow
back at the end.
"""
import hashlib
import http.client
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import time

from direction import fixture, profile

PASSWORD = 'qa-mail-secret-7f3a'
MAIL_HOST = 'smtp.qa.invalid'      # the mail server the password is stored for: the console must name it when the password is set


def verify(root, project, compose, override, env):
    root = Path(root)
    direction = fixture(root)
    hosts = direction['portal_hosts']
    # Which directions this deployment carries: inbound and outbound each alone, or both on one core.
    deployed = {'inbound': direction['mode'] in ('inbound', 'bidirectional'),
                'outbound': direction['mode'] in ('outbound', 'bidirectional')}
    # The approval entrances follow the zone registry's capabilities, whatever the deployment direction: only the portal
    # an approved outbound file lands at may handle approvals (on by default); the portal files are submitted from never
    # may, and the console shows it without a switch.
    outbound = profile('outbound')
    default_portals = {outbound['download_zone']: True}
    closed_portals = [outbound['upload_zone']]
    # What flow.py left behind (nothing with --skip-identity): the transfer it had approved and, outbound, the
    # one-level workflow it was approved under.
    record = root / 'flow-result.json'
    flown = json.loads(record.read_text()) if record.exists() else None
    configured = deployed['outbound'] and flown is not None
    values = dict(line.split('=', 1) for line in (root / 'answers.env').read_text().splitlines()
                  if line and not line.startswith('#'))
    dc = ['docker', 'compose', '--env-file', str(env), '-p', project, '-f', str(compose), '-f', str(override)]
    manager = [str(Path(__file__).resolve().parent.parent / 'manage.sh'), '--env', str(root / 'answers.env')]
    secrets = Path(values['HOST_SECRETS_DIR'])
    context = ssl.create_default_context(cafile=str(root / 'tls/clients/edge-ca.pem'))

    def run(args, data=None):
        result = subprocess.run([str(item) for item in args], text=True, capture_output=True, input=data)
        if result.returncode:
            raise RuntimeError(f'Operation failed: {result.stderr[-1500:]} {result.stdout[-500:]}')
        return result

    def manage(command, *arguments, data=None):
        result = run(manager + [command, *arguments], data)
        return json.loads([line for line in result.stdout.splitlines() if line.startswith('{')][-1])

    def https(zone, method, path, body=None, headers=None):
        """One HTTPS request from the host through a published gateway port, verifying the fixture CA and name."""
        raw = b'' if body is None else json.dumps(body).encode()
        hostname = hosts[zone]
        request = [f'{method} {path} HTTP/1.1', f'Host: {hostname}', 'Connection: close', 'Content-Length: ' + str(len(raw))]
        request += [f'{name}: {value}' for name, value in (headers or {}).items()]
        with socket.create_connection(('127.0.0.1', int(values[zone.upper() + '_PORT'])), timeout=15) as plain:
            with context.wrap_socket(plain, server_hostname=hostname) as tls:
                tls.sendall(('\r\n'.join(request) + '\r\n\r\n').encode() + raw)
                response = http.client.HTTPResponse(tls)
                response.begin()
                payload = response.read()
                return response.status, payload, response.msg.get_all('Set-Cookie') or []

    def wait_ready():
        deadline = time.monotonic() + 420
        while time.monotonic() < deadline:
            try:
                if https('admin', 'GET', '/ready')[0] == 200:
                    return
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(3)
        raise RuntimeError('the admin portal did not report ready')

    def sign_in():
        # The synthetic QA administrator was created by gateway_health.py, which leaves its password file for the
        # scripts that follow (the fixture directory is private and removed with the fixture).
        password = (root / 'qa-admin-password').read_text().strip()
        status, _, cookies = https('admin', 'POST', '/v1/auth/login', {'username': 'admin', 'password': password})
        if status != 200 or not cookies:
            raise RuntimeError(f'the local administrator could not sign in at the management console: HTTP {status}')
        # Production issues an HttpOnly cookie session (never a bearer token); only the cookie pair is echoed back.
        return {'Cookie': '; '.join(item.split(';', 1)[0].strip() for item in cookies)}

    def call(method, path, body=None, headers=None):
        """A request to the management API through the admin gateway; returns (status, parsed JSON).

        One cookie session is reused (the management login is rate-limited). A cookie-authenticated mutation
        must carry the CSRF header, exactly as the console does.
        """
        if headers is None:
            headers = {**session, **({} if method == 'GET' else {'X-SFSS-CSRF': '1'})}
        status, payload, _ = https('admin', method, path, body, headers)
        return status, json.loads(payload) if payload else {}

    def stored_password():
        """Read the stored file's metadata and digest as the service account (the directory is closed to the host)."""
        image = json.loads((root / 'state/config/images.lock.json').read_text())['PYTHON_IMAGE']
        script = ("import hashlib,json,stat;from pathlib import Path;p=Path('/secrets/smtp-password');"
                  "i=p.lstat() if p.exists() else None;"
                  "print(json.dumps({'present':i is not None} if i is None else {'present':True,"
                  "'regular':stat.S_ISREG(i.st_mode),'uid':i.st_uid,'gid':i.st_gid,"
                  "'mode':oct(stat.S_IMODE(i.st_mode)),'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}))")
        result = run(['docker', 'run', '--rm', '--network', 'none', '--read-only', '--user', '10001:10001', '--cap-drop', 'ALL',
                      '--security-opt', 'no-new-privileges:true', '--mount', f'type=bind,src={secrets},dst=/secrets,readonly',
                      image, 'python', '-c', script])
        return json.loads(result.stdout.strip().splitlines()[-1])

    # The stored file names the mail server it was set for on its first line; the password follows.
    expected = hashlib.sha256(f'smtp-endpoint: {MAIL_HOST}:587\n{PASSWORD}\n'.encode()).hexdigest()
    definition = {'enabled': True, 'name': '外发审批', 'remind_after_minutes': 60, 'remind_repeat_minutes': 0,
                  'levels': [{'name': '一级', 'approvers': ['qa-alice']}, {'name': '二级', 'approvers': ['qa-alice']}],
                  'email': {'notify': False, 'host': '', 'port': 587, 'security': 'starttls', 'username': '', 'sender': '',
                            'portal_url': ''}}
    session = sign_in()

    # 1. A fresh deployment has no mail password, and the console says so. The workflow is as flow.py left it:
    #    untouched (disabled), or configured on an outbound deployment with the approver of its transfer. The approval
    #    entrances are at their defaults (by the zone registry's capabilities, for either direction).
    status, payload = call('GET', '/v1/admin/approval-workflow')
    found = payload.get('workflow') or {}
    if (status != 200 or payload.get('password_file_present') is not False or found.get('enabled') is not configured
            or [level['approvers'] for level in found.get('levels', [])] != ([['qa-bob']] if configured else [])
            or found.get('portals') != default_portals or found.get('portals_closed') != closed_portals):
        raise RuntimeError(f'unexpected initial workflow state: HTTP {status} {payload}')
    print('PASS: the console reports no mail password on a fresh deployment and the default approval entrances '
          '(only the portal approved outbound files land at may handle them; the submitting portal never may)'
          + (' and the workflow the transfer flow configured' if configured else ''), flush=True)

    # 2. manage.sh smtp-password: the password travels on stdin only and is stored by a one-off container. The password
    #    is stored for the mail server the console names at that moment: the first line of the file records it, and the
    #    core sends the password to that server and no other (a platform administrator who changes the server on the
    #    console cannot have the host's password sent elsewhere). With no server named, the command refuses.
    refused = subprocess.run(manager + ['smtp-password'], text=True, capture_output=True, input=PASSWORD + '\n')
    if refused.returncode == 0 or 'set the mail server on the console' not in refused.stdout + refused.stderr \
            or stored_password()['present'] is not False:
        raise RuntimeError(f'smtp-password was not refused while the console names no mail server: '
                           f'{refused.returncode} {refused.stdout[-300:]}')
    print('PASS: smtp-password is refused while the console names no mail server, and stores nothing', flush=True)
    # The workflow as it was found (step 8 leaves it so): flow.py's definition, or the disabled valid definition of step 6
    # (the initial one names the same approver on both levels, which the console refuses).
    as_found = found if configured else {**definition, 'enabled': False,
                                         'levels': [{'name': '部门主管', 'approvers': ['qa-alice']},
                                                    {'name': '安全负责人', 'approvers': ['qa-bob']}]}
    status, payload = call('PUT', '/v1/admin/approval-workflow', {**as_found, 'email': {**as_found['email'], 'host': MAIL_HOST}})
    if status != 200:
        raise RuntimeError(f'the mail server could not be named on the console: HTTP {status} {payload}')
    result = run(manager + ['smtp-password'], PASSWORD + '\n')
    outcome = json.loads([line for line in result.stdout.splitlines() if line.startswith('{')][-1])
    if outcome.get('stored') is not True or outcome.get('endpoint') != f'{MAIL_HOST}:587' or PASSWORD in result.stdout + result.stderr:
        raise RuntimeError(f'smtp-password did not confirm the storage for the mail server the console names, '
                           f'or echoed the password: {outcome}')
    stored = stored_password()
    if stored != {'present': True, 'regular': True, 'uid': 10001, 'gid': 10001, 'mode': '0o400', 'sha256': expected}:
        raise RuntimeError(f'the stored password file has unexpected metadata: {stored}')
    status, payload = call('PUT', '/v1/admin/approval-workflow', as_found)
    if status != 200:
        raise RuntimeError(f'the workflow could not be put back as it was found: HTTP {status} {payload}')
    print('PASS: manage.sh smtp-password stored the password through a one-off container for the mail server the console '
          'named (UID 10001, 0400, stdin only; the file names that server on its first line)', flush=True)

    # 3. The running core picks the file up without a restart.
    status, payload = call('GET', '/v1/admin/approval-workflow')
    if status != 200 or payload['password_file_present'] is not True:
        raise RuntimeError(f'the console did not report the stored mail password without a restart: HTTP {status} {payload}')
    print('PASS: the console reports the mail password without restarting the core', flush=True)

    # 4. Bad passwords are refused and leave the stored one unchanged.
    for rejected in ('\n', 'has a space\n', 'x' * 257 + '\n'):
        result = subprocess.run(manager + ['smtp-password'], text=True, capture_output=True, input=rejected)
        if result.returncode == 0 or 'printable ASCII' not in result.stdout + result.stderr:
            raise RuntimeError(f'an invalid SMTP password was not refused: {result.returncode} {result.stdout[-300:]}')
    if stored_password()['sha256'] != expected:
        raise RuntimeError('a refused password changed the stored one')
    print('PASS: empty, spaced and over-long passwords are refused; the stored password is unchanged', flush=True)

    # 5. The password file is not part of the configuration seal: preflight passes with no fingerprint in between.
    run(dc + ['stop', 'core'])
    try:
        preflight = manage('preflight')
    finally:
        run(dc + ['up', '-d', 'core'])
    wait_ready()
    if preflight.get('status') != 'ok':
        raise RuntimeError(f'preflight did not pass after storing the mail password: {preflight}')
    print('PASS: preflight passes after the mail password was stored (the file is outside the configuration seal)', flush=True)

    # 6. The console configures the workflow through the admin gateway: every reason for a refusal, then a valid save.
    session = sign_in()
    status, payload = call('GET', '/v1/admin/effective-policy')
    if status != 200 or payload.get('approval_provider_order') != ['local', 'wecom', 'workflow'] \
            or set(payload['approval_providers']) != {'local', 'wecom', 'workflow'}:
        raise RuntimeError(f'the effective policy does not deliver the approval providers: HTTP {status} {payload}')
    if any(payload['directions'].get(name, {}).get('deployed') is not carried for name, carried in deployed.items()):
        # 单引号 f-string 的替换字段里用了双引号时，字面部分不能再出现双引号（3.12 起报 unterminated f-string literal）。
        raise RuntimeError(f'this fixture is a {direction["mode"]} deployment; exactly the directions it carries must be '
                           f'deployed: {payload["directions"]}')
    # A cookie session may not mutate without the CSRF header: the new endpoints get the same protection as the rest.
    status, payload = call('PUT', '/v1/admin/approval-workflow', definition, headers=session)
    if status != 403 or 'CSRF' not in payload.get('error', ''):
        raise RuntimeError(f'a mutation without the CSRF header was not refused: HTTP {status} {payload}')
    print('PASS: a workflow change from a cookie session is refused without the CSRF header (403)', flush=True)
    status, payload = call('PUT', '/v1/admin/approval-workflow', definition)
    if status != 400 or '不能同时是第 1 级和第 2 级' not in payload.get('error', ''):
        raise RuntimeError(f'an invalid workflow was not refused with its reason: HTTP {status} {payload}')
    definition.update(levels=[{'name': '一级', 'approvers': ['bad name!']}], remind_after_minutes=0, remind_repeat_minutes=30)
    status, payload = call('PUT', '/v1/admin/approval-workflow', definition)
    if status != 400 or '不是合法的账号名' not in payload['error'] or '必须设置提醒时间' not in payload['error']:
        raise RuntimeError(f'the console did not receive every reason at once: HTTP {status} {payload}')
    definition.update(levels=[{'name': '部门主管', 'approvers': ['qa-alice']}, {'name': '安全负责人', 'approvers': ['qa-bob']}],
                      remind_after_minutes=60, remind_repeat_minutes=0)
    status, payload = call('PUT', '/v1/admin/approval-workflow', definition)
    saved = payload.get('workflow') or {}
    if status != 200 or saved.get('enabled') is not True or [level['approvers'] for level in saved.get('levels', [])] != [['qa-alice'], ['qa-bob']]:
        raise RuntimeError(f'the workflow was not saved through the admin gateway: HTTP {status} {payload}')
    status, payload = call('GET', '/v1/admin/approval-workflow')
    if status != 200 or payload['workflow'] != saved or payload['delivery_problems'] != [] or payload['password_file_present'] is not True:
        raise RuntimeError(f'the saved workflow was not read back: HTTP {status} {payload}')
    status, payload = call('GET', '/v1/admin/approval-requests')
    listed = payload.get('requests') or []
    if status != 200 or [row['id'] for row in listed] != ([flown['transfer']] if flown else []):
        raise RuntimeError(f'the request list is not as the transfer flow left it through the admin gateway: HTTP {status} {payload}')
    if flown:
        first = listed[0]
        if ((first['state'], first['request_state'], first['current_level']) != (flown['state'], 'approved', 1)
                or [step['username'] for step in (first.get('approval') or {}).get('history', [])] != [flown['approver']]):
            raise RuntimeError(f'the request the transfer flow had approved is not listed as approved by its approver: {first}')
        print(f'PASS: the console lists the request flow.py had approved ({flown["approver"]}, one level) through the admin gateway', flush=True)
    print('PASS: the console refuses an invalid workflow with every reason and saves a valid one through the admin gateway', flush=True)

    # 7. The zone gateways route no management path. The approver paths exist only where the deployment has them:
    #    a deployment without outbound has none (404 from the gateways); with outbound, both zone gateways forward them to
    #    the core, which answers 401 without a session.
    for zone in ('red', 'green'):
        for method, path in (('GET', '/v1/approvals/pending'),
                             ('POST', '/v1/outbound/00000000-0000-0000-0000-000000000000/decision'),
                             ('GET', '/v1/admin/approval-workflow'), ('GET', '/v1/admin/approval-requests')):
            status, _, _ = https(zone, method, path, {} if method == 'POST' else None)
            approver = path.startswith(('/v1/approvals/', '/v1/outbound/'))
            expected = 401 if approver and deployed['outbound'] else 404
            if status != expected:
                raise RuntimeError(f'the {zone} gateway of this {direction["mode"]} deployment answered {method} {path} '
                                   f'with HTTP {status} (expected {expected})')
    print('PASS: the zone gateways of the inbound-only deployment route neither the approver paths nor management paths'
          if not deployed['outbound'] else
          'PASS: the zone gateways of a deployment that carries outbound route the approver paths to the core (401 without a session) '
          'and no management path', flush=True)

    # 8. Leave the workflow as it was found: disabled (inbound; nothing needs it there), or the definition flow.py
    #    configured (a deployment that carries outbound). The mail password is synthetic QA data and stays with the fixture.
    status, payload = call('PUT', '/v1/admin/approval-workflow', found if configured else {**definition, 'enabled': False})
    if status != 200 or payload['workflow']['enabled'] is not configured:
        raise RuntimeError(f'the workflow could not be left as it was found: HTTP {status} {payload}')


if __name__ == '__main__':
    verify(*sys.argv[1:])
