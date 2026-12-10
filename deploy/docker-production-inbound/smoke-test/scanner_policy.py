"""The host-authorized switch that turns virus scanning (ClamAV) off, against a real deployment.

Production must scan with ClamAV; the console may drop it only where the deployment answers grant that
(``SFSS_ALLOW_CLAMAV_DISABLE=yes``: sealed configuration that only the host's root can change). Every step is
performed the way an operator performs it:

* default posture: the answers grant nothing, so the console cannot drop ClamAV and nothing changes;
* the host grants it: the answers file is edited and a ``set-access-policy`` whose list really changes re-renders
  the configuration (the ``manage.sh`` steps ``stack.sh set-access-policy`` drives: stop, write and re-render,
  reseal, start);
* the administrator switches virus scanning off in the console: staged, the runtime reports the drifted
  configuration until the host reseals, and the change is in the tamper-evident audit log;
* the host reseals and restarts (stop, fingerprint, start): the running scanner chain is YARA only, the
  production preflight approves that state, and the pages of every portal carry the notice;
* switching it on again and withdrawing the grant on the host go through the same flow, and the deployment
  ends as it began.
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
import uuid

from prepare import PORTAL_HOSTS

GRANT = 'SFSS_ALLOW_CLAMAV_DISABLE'
OFF, ON = 'yara', 'clamav,yara'
EXTRA = '10.255.255.0/24'          # a management source network that changes nothing on the host, to make the list really change
FIELDS = ('retention_hours', 'max_upload_mb', 'multipart_chunk_mb', 'upload_session_hours',
          'max_active_uploads_per_user', 'max_staged_gb_per_user', 'min_free_gb', 'clamav_host', 'clamav_port', 'yara_rules')


def require(condition, message, **observed):
    """Fail with what was actually seen: the fixture is gone by the time anybody reads the message."""
    if not condition:
        raise RuntimeError(message + (f' -- {observed}' if observed else ''))


def verify(root, project, compose, override, env):
    root = Path(root)
    answers = root / 'answers.env'
    values = dict(line.split('=', 1) for line in answers.read_text().splitlines()
                  if line and not line.startswith('#'))
    dc = ['docker', 'compose', '--env-file', str(env), '-p', project, '-f', str(compose), '-f', str(override)]
    manager = [str(Path(__file__).resolve().parent.parent / 'manage.sh'), '--env', str(answers)]
    config = root / 'state/config'
    context = ssl.create_default_context(cafile=str(root / 'tls/clients/edge-ca.pem'))

    def run(args):
        result = subprocess.run([str(item) for item in args], text=True, capture_output=True)
        if result.returncode:
            raise RuntimeError(f'Operation failed: {result.stderr[-1500:]} {result.stdout[-500:]}')
        return result

    def manage(command, *arguments):
        result = run(manager + [command, *arguments])
        return json.loads([line for line in result.stdout.splitlines() if line.startswith('{')][-1])

    def https(zone, method, path, body=None, headers=None):
        """One HTTPS request from the host through a published gateway port, verifying the fixture CA and name."""
        raw = b'' if body is None else json.dumps(body).encode()
        hostname = PORTAL_HOSTS[zone]
        request = [f'{method} {path} HTTP/1.1', f'Host: {hostname}', 'Connection: close', 'Content-Length: ' + str(len(raw))]
        request += [f'{name}: {value}' for name, value in (headers or {}).items()]
        with socket.create_connection(('127.0.0.1', int(values[zone.upper() + '_PORT'])), timeout=15) as plain:
            with context.wrap_socket(plain, server_hostname=hostname) as tls:
                tls.sendall(('\r\n'.join(request) + '\r\n\r\n').encode() + raw)
                response = http.client.HTTPResponse(tls)
                response.begin()
                payload = response.read()
                return response.status, payload, response.msg.get_all('Set-Cookie') or []

    def core_values():
        return dict(line.split('=', 1) for line in (config / 'core.env').read_text().splitlines())

    def sealed():
        """The rendered core configuration agrees with the sealed inventory: the grant belongs to the sealed configuration."""
        recorded = json.loads((config / 'deployment.lock.json').read_text())['core.env']
        return recorded == hashlib.sha256((config / 'core.env').read_bytes()).hexdigest()

    session = {}

    def sign_in():
        # The synthetic QA administrator was created by gateway_health.py, which leaves its password file for the
        # scripts that follow (the fixture directory is private and removed with the fixture).
        password = (root / 'qa-admin-password').read_text().strip()
        status, _, cookies = https('admin', 'POST', '/v1/auth/login', {'username': 'admin', 'password': password})
        if status != 200 or not cookies:
            raise RuntimeError(f'the local administrator could not sign in at the management console: HTTP {status}')
        # Production issues an HttpOnly cookie session (never a bearer token); only the cookie pair is echoed back.
        session.clear()
        session.update({'Cookie': '; '.join(item.split(';', 1)[0].strip() for item in cookies)})

    def call(method, path, body=None):
        """A request to the management API through the admin gateway; returns (status, parsed JSON).

        Sessions live in the database and survive restarts, so one cookie session is reused and renewed only when
        the core no longer accepts it. A cookie-authenticated mutation carries the CSRF header, as the console does.
        """
        for attempt in (1, 2):
            if not session: sign_in()
            headers = {**session, **({} if method == 'GET' else {'X-SFSS-CSRF': '1'})}
            status, payload, _ = https('admin', method, path, body, headers)
            if status != 401 or attempt == 2: break
            sign_in()
        return status, json.loads(payload) if payload else {}

    def readiness():
        """(HTTP status, parsed body) of the admin entrance's /ready."""
        try:
            status, payload, _ = https('admin', 'GET', '/ready')
            return status, json.loads(payload) if payload else {}
        except (OSError, http.client.HTTPException, ValueError):
            return 0, {}

    def wait_ready():
        deadline = time.monotonic() + 420
        while time.monotonic() < deadline:
            status, body = readiness()
            if status == 200 and body.get('status') == 'ready':
                return body
            time.sleep(3)
        raise RuntimeError('the admin portal did not report ready')

    def restart(*offline):
        """What the operator does after a staged change or on the host: stop, the offline steps, start."""
        run(dc + ['stop'])
        try:
            for action in offline: action()
        finally:
            run(dc + ['up', '-d'])
        return wait_ready()

    def grant_in_answers(present):
        """The host's root edits the answers file: add or remove the grant."""
        lines = [line for line in answers.read_text().splitlines() if not line.startswith(GRANT + '=')]
        answers.write_text(''.join(line + '\n' for line in lines) + (GRANT + '=yes\n' if present else ''))

    def read_config():
        """The configuration as the console reads it (GET /v1/admin/config)."""
        status, console = call('GET', '/v1/admin/config')
        require(status == 200, 'the configuration could not be read', http=status)
        return console

    def save_scanners(names):
        """The console's own save: everything read back from /v1/admin/config, only the scanner set changed."""
        console = read_config()
        return console, call('PUT', '/v1/admin/config', {**{name: console[name] for name in FIELDS}, 'scanners': names})

    def scanning():
        """(virus_scanning state, the notice wording) as /v1/me delivers them to every portal."""
        status, me = call('GET', '/v1/me')
        require(status == 200, '/v1/me was not answered', http=status)
        return me['virus_scanning'], me['labels']['virus_scanning']

    def refused(names, reason):
        """Saving this scanner set must be refused with that reason, and must change nothing."""
        status, payload = save_scanners(names)[1]
        require(status == 400 and reason in payload.get('error', ''),
                f'{names!r} was not refused with "{reason}"', http=status, reply=payload)

    def posture():
        """(scanners saved in the database, virus_scanning state) through the console."""
        return read_config().get('scanners'), scanning()[0]

    def seen():
        """What the host and the console currently say about the grant."""
        return {'grant_in_core_env': core_values().get(GRANT), 'sealed': sealed(),
                'allow_clamav_disable': read_config().get('allow_clamav_disable'), 'virus_scanning': scanning()[0]}

    wait_ready()
    recorded = manage('show-access-policy')
    require(recorded.get('recorded'), 'deploy must record the access policy before the virus scanning switch can be exercised')
    expected = list(recorded['management_source_cidrs'])

    # 1. Default posture: the deployment grants nothing, so the console cannot drop ClamAV and nothing changes.
    console = read_config()
    require(console.get('allow_clamav_disable') is False and console.get('scanners') == ON and GRANT not in core_values()
            and not any(line.startswith(GRANT + '=') for line in answers.read_text().splitlines()),
            'the fixture was expected to run without the grant and with ClamAV in the scanner chain', **seen())
    refused(OFF, 'must include clamav')
    refused('mock,yara', 'exclude mock')
    require(posture() == (ON, {'enabled': True, 'may_disable': False}) and readiness()[0] == 200,
            'a refused change altered the running configuration', **seen())
    print('PASS: without the grant in the answers the console cannot switch virus scanning off (nor admit mock); nothing changed', flush=True)

    # 2. The host grants it. The answers file is sealed configuration: a change is re-rendered by the reviewed
    #    operation stack.sh set-access-policy drives (stop, write the record and re-render, reseal, start). The
    #    record has to change for it, so an unused management source network goes in and comes out again at the end.
    def grant():
        grant_in_answers(True)
        manage('set-access-policy', '--management-cidrs', ','.join(expected + [EXTRA]))
        manage('fingerprint')
    restart(grant)
    console = read_config()
    require(console.get('allow_clamav_disable') is True and core_values().get(GRANT) == 'yes' and sealed()
            and posture() == (ON, {'enabled': True, 'may_disable': True}),
            'the grant did not reach the sealed core configuration after the re-render, the reseal and the restart', **seen())
    print('PASS: SFSS_ALLOW_CLAMAV_DISABLE in the answers reaches the sealed core configuration; the console may now switch virus scanning off', flush=True)

    # 3. The administrator switches virus scanning off: staged, the data plane stays closed until the host reseals.
    before, (status, saved) = save_scanners(OFF)
    require(status == 200 and (saved.get('status'), saved.get('configuration_accepted'), saved.get('restart_required')) == ('staged', False, True),
            'switching virus scanning off was not staged', http=status, reply=saved)
    state, wording = scanning()
    status, body = readiness()
    _, metrics, _ = https('admin', 'GET', '/metrics')
    require(state == {'enabled': False, 'may_disable': True} and bool(wording.get('disabled_notice'))
            and status == 503 and body.get('configuration', {}).get('status') == 'drifted'
            and b'sfss_runtime_accepted 0' in metrics,
            'the staged change was not reported as off, or the runtime is still accepted', me=state, ready=status,
            configuration=body.get('configuration'), runtime_accepted=b'sfss_runtime_accepted 1' in metrics)
    print('PASS: switching virus scanning off is staged; the console is told virus scanning is off and the runtime is not accepted until resealed', flush=True)

    # 4. ... the host reseals and restarts. start runs the production preflight first: it must approve a deployment
    #    that legitimately runs YARA only. The audit export also needs the core stopped.
    audit = root / f'audit-virus-scanning-{uuid.uuid4().hex[:8]}.jsonl'
    preflight = {}
    def reseal():
        manage('export-audit', '--output', str(audit))
        manage('fingerprint')
        preflight.update(manage('preflight'))
    body = restart(reseal)
    adapters = sorted(item['name'] for item in body['scanners'])
    changes = [json.loads(line)['event'] for line in audit.read_text().splitlines() if line.strip()]
    switched_off = [event for event in changes if event['action'] == 'admin.config.update'
                    and json.loads(event['details']).get('scanners') == OFF]
    unchanged = {name: read_config()[name] for name in FIELDS} == {name: before[name] for name in FIELDS}
    require(adapters == ['yara'] and posture() == (OFF, {'enabled': False, 'may_disable': True}) and unchanged,
            'the restart did not come up with YARA only, or the save changed more than the scanner set',
            adapters=adapters, **seen())
    require(preflight.get('status') == 'ok' and preflight.get('production_candidate') is True
            and preflight['checks']['scanners']['policy_errors'] == [],
            'the production preflight did not approve the deployment with virus scanning off',
            status=preflight.get('status'), failed_checks=preflight.get('failed_checks'),
            scanners=preflight.get('checks', {}).get('scanners'))
    require(len(switched_off) == 1 and switched_off[0]['actor'] == 'admin' and switched_off[0]['outcome'] == 'success',
            'switching virus scanning off is missing from the tamper-evident audit log', events=len(switched_off))
    for zone in PORTAL_HOSTS:
        for path, marker in (('/' + zone, 'id="virus-scan-banner"'), ('/app.js', 'virus-scan-banner')):
            status, payload, _ = https(zone, 'GET', path)
            require(status == 200 and marker.encode() in payload,
                    f'the {zone} portal does not serve {path} with the virus scanning notice', http=status, marker=marker)
    print('PASS: after the reseal and restart the scanner chain is YARA only; the production preflight approves it', flush=True)
    print('PASS: the switch is in the audit log (admin.config.update) and every portal page carries the notice element', flush=True)

    # 5. Switching it on again goes through the same flow and ends with ClamAV back in the chain.
    deadline = time.monotonic() + 300
    while True:
        status, saved = save_scanners(ON)[1]
        if status == 200: break
        # clamd was recreated by the preflight and may still be loading its database: a failed health check saves nothing.
        require(status == 503 and time.monotonic() < deadline,
                'switching virus scanning on was not accepted', http=status, reply=saved)
        time.sleep(5)
    require(saved.get('status') == 'staged', 'switching virus scanning on was not staged', reply=saved)
    body = restart(lambda: manage('fingerprint'))
    adapters = sorted(item['name'] for item in body['scanners'])
    require(adapters == ['clamav', 'yara'] and posture() == (ON, {'enabled': True, 'may_disable': True}),
            'virus scanning was not restored', adapters=adapters, **seen())
    print('PASS: virus scanning is switched back on through the same flow; ClamAV is back in the scanner chain', flush=True)

    # 6. The host withdraws the grant: back to the default posture, with the access policy as it was.
    def withdraw():
        grant_in_answers(False)
        manage('set-access-policy', '--management-cidrs', ','.join(expected))
        manage('fingerprint')
    restart(withdraw)
    console = read_config()
    require(console.get('allow_clamav_disable') is False and GRANT not in core_values() and sealed()
            and manage('show-access-policy')['management_source_cidrs'] == expected,
            'withdrawing the grant did not re-render and reseal the configuration, or changed the access policy', **seen())
    refused(OFF, 'must include clamav')
    require(posture() == (ON, {'enabled': True, 'may_disable': False}), 'the deployment did not return to its default posture', **seen())
    print('PASS: withdrawing the grant on the host re-renders and reseals; the console cannot switch virus scanning off again', flush=True)


if __name__ == '__main__':
    verify(*sys.argv[1:])
