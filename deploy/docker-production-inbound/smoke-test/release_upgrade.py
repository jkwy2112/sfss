"""In-place release upgrade against a real deployment: the core image changes, the data stays.

``stack.sh upgrade-release`` runs only as root on the host and asks for confirmation, so — as the other scripts
do for ``set-access-policy`` — its steps are performed here one by one with ``manage.sh``, in the same order:
stop → ``upgrade-release`` (data backup, snapshot, image lock, re-render, reseal, audit record, preflight) →
start → verify; and when the new release does not come up, ``rollback-release`` → start again.

Two releases are made first the way the build workstation makes them (``lock-images`` → ``build`` →
``export-release``, each from its own copy of this source), so the image lock handed to ``upgrade-release`` is
exactly what an operator hands over:

* the working release differs from the installed one in one line of ``src``: the application version, which the
  running core reports in ``/metrics`` as ``sfss_build_info``. Only the core image differs — the updater is
  rebuilt to the same content, and the base images, ``compose.yaml`` and the database schema are unchanged.
* the broken release differs in one line more: its server process exits before serving anything. ``sfss-admin``
  in the same image still works, so the release passes every offline check and fails only once it is started.

Read from the running core before and after each change: accounts, sessions, files, both allowlists (the
network access policy in the database and the upload source networks) and the audit log. One file is uploaded
here by a service identity (platform administrators may not transfer files), so the check does not depend on the
SSO flow having run. The access policy is first given values that are in no answers file, so that the
re-render is seen to follow the database record: a management source network, and a source network for the
download portal. The portal list is the case that matters for an upgrade: it is one of the answers' values that
render() overlays with the database record while compose.env is checked against the answers, and an upgrade
after a portal list had been changed on the host was rolled back (2026-12-21).

Everything follows the deployment direction (direction.py): the upload and download portals, the service-token
permissions, the upload source key and the image tags of the two releases. On an outbound deployment a transfer
downloads only after an approval, and the stage signs in from the host as the local administrator alone: so it
first saves, through the console, a one-level workflow whose approver is that administrator (nobody else here
could decide), points the outbound policy at it, and approves its own transfer through the management console.
The fixture ends with that workflow in place.

This is the last stage. It replaces the running core, and everything after an upgrade has to be done with the
new release's own kit. The deployment ends on the working release, with the access policy it began with.
"""
import hashlib
import http.client
import json
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time

from direction import fixture, legs

KIT = Path(__file__).resolve().parent.parent             # the installed release's own kit
ACCOUNT = 'qa-release-upgrade'                           # a service identity: platform administrators may not transfer files
FILENAME = 'release-upgrade-probe.txt'
EXTRA = '10.255.255.0/24'           # a management source network that changes nothing on the host, as access_policy.py uses
PORTAL = '10.255.254.0/24'          # a source network allowed to open the download portal; an answers value, unlike EXTRA
UPGRADED, ROLLED_BACK = 'platform.release.upgraded', 'platform.release.rolled_back'
MAIN = 'def main():\n    parser = argparse.ArgumentParser(description="SFSS foundation API")\n'
EXIT = '    raise SystemExit("synthetic QA release: this core does not start")\n'
FILES = ('images.lock.json', 'compose.env', 'core.env', 'admin.conf', 'deployment.lock.json')


def require(condition, message, **observed):
    """Fail with what was actually seen: the fixture is gone by the time anybody reads the message."""
    if not condition:
        raise RuntimeError(message + (f' -- {observed}' if observed else ''))


def build_release(root, answers, installed, release_id, broken, record, image_prefix):
    """The build workstation, for one release: a copy of this source carrying the release's own difference,
    locked, built and exported with its own kit, as RELEASE-HANDOFF.md makes a release."""
    home, repo = root / 'releases' / release_id, root / 'releases' / release_id / 'source'
    ignore = shutil.ignore_patterns('__pycache__', 'docker-test', 'docker-test-outbound')
    shutil.copytree(KIT.parent.parent / 'src', repo / 'src', ignore=ignore)
    shutil.copytree(KIT.parent, repo / 'deploy', ignore=ignore)
    shutil.copyfile(KIT.parent.parent / 'requirements-production.txt', repo / 'requirements-production.txt')
    # Difference one: the application version. The running core reports it in /metrics as sfss_build_info; /ready
    # reports the release ID from its configuration. Both naming the new release is what shows that the new core
    # image is the one serving.
    init = repo / 'src/sfss/__init__.py'
    text, replaced = re.subn(r'(?m)^__version__ = "[^"\n]*"$', f'__version__ = "{release_id}"', init.read_text())
    require(replaced == 1, 'src/sfss/__init__.py no longer has exactly one __version__ line', replacements=replaced)
    init.write_text(text)
    if broken:
        # Difference two: the server process exits before it serves anything. sfss-admin in the same image is not
        # affected, so the release passes every offline check and fails only once it is started — the case the
        # automatic rollback exists for.
        server = repo / 'src/sfss/server.py'
        text = server.read_text()
        require(text.count(MAIN) == 1, 'src/sfss/server.py no longer has the expected main() marker',
                occurrences=text.count(MAIN))
        server.write_text(text.replace(MAIN, MAIN + EXIT))
    values = dict(line.split('=', 1) for line in answers.read_text().splitlines()
                  if line and not line.startswith('#'))
    values.update({'HOST_STATE_DIR': str(home / 'build-state'), 'HOST_SECRETS_DIR': str(home / 'build-secrets'),
                   'HOST_TLS_DIR': str(home / 'build-tls'), 'SFSS_RELEASE_ID': release_id})
    for name in ('PYTHON_IMAGE', 'NGINX_IMAGE', 'CLAMAV_IMAGE'):
        values[name + '_SOURCE'] = installed[name + '_SOURCE']        # the base images of the installed release
    build = home / 'build.env'
    build.write_text(''.join(f'{key}={value}\n' for key, value in values.items()))
    build.chmod(0o600)
    manager = [str(repo / 'deploy/docker-production-inbound/manage.sh'), '--env', str(build)]
    tags = json.loads(record.read_text())['tags'] if record.exists() else []

    def step(*arguments):
        result = subprocess.run([str(item) for item in manager + list(arguments)], text=True, capture_output=True)
        require(result.returncode == 0, f'the build workstation step {arguments[0]} failed',
                output=(result.stdout + result.stderr)[-2000:])
        return [line for line in result.stdout.splitlines() if line.startswith('{')][-1]

    def remember():
        record.write_text(json.dumps({'tags': sorted(set(tags))}))

    step('lock-images', '--offline-images')
    step('build')
    # What the build tagged (the kit names its images by the deployment direction); harness.py removes the tags with the fixture.
    tags.extend(f'{image_prefix}-{kind}:{release_id}' for kind in ('production', 'updater'))
    remember()
    exported = json.loads(step('export-release', '--output', str(home / 'export')))
    tags.extend(exported['images'].values())
    remember()
    # The images were built on this host and are in its image list already; the archive is the transport to
    # another host and is not needed here.
    (home / 'export/images.tar').unlink()
    return {'id': release_id, 'kit': str(repo / 'deploy/docker-production-inbound'),
            'lock': str(home / 'export/images.lock.json'), 'sha256': exported['lock_sha256'],
            'core': json.loads((home / 'export/images.lock.json').read_text())['CORE_IMAGE_ID']}


def verify(root, project, compose, override, env):
    root = Path(root)
    direction = fixture(root)
    hosts = direction['portal_hosts']
    # The probe file takes the inbound leg whenever the deployment has one (green -> red: released without an
    # approval); an outbound-only deployment has just its outbound leg, where the administrator approves through the
    # console. A bidirectional deployment lists its inbound leg first.
    leg = legs(direction)[0]
    inbound, mode = leg['inbound'], leg['flow']           # mode: the direction named in the upload session
    # Where the probe file is uploaded and downloaded (green -> red inbound, red -> green outbound), where a transfer is
    # read and downloaded, and what the pipeline calls a released transfer.
    upload_zone, download_zone = leg['upload_zone'], leg['download_zone']
    route, released = ('/v1/objects', 'released') if inbound else ('/v1/outbound', 'released_to_green')
    answers = root / 'answers.env'
    values = dict(line.split('=', 1) for line in answers.read_text().splitlines()
                  if line and not line.startswith('#'))
    dc = ['docker', 'compose', '--env-file', str(env), '-p', project, '-f', str(compose), '-f', str(override)]
    config = root / 'state/config'
    context = ssl.create_default_context(cafile=str(root / 'tls/clients/edge-ca.pem'))
    record = root / 'release-upgrade.json'        # image tags made here; harness.py removes them with the fixture
    started, count = time.monotonic(), 0

    def passed(text):
        nonlocal count
        count += 1
        print(f'PASS {count}: {text}', flush=True)

    def attempt(arguments, timeout=900):
        """(exit code, output) of a command that is allowed to fail. What the command printed before it ran out of
        time is kept: a step that hangs has to say where it was."""
        try:
            result = subprocess.run([str(item) for item in arguments], text=True, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            # 超时异常里的输出是字节（即使指定了文本模式）；不保留的话，卡住的那一步就无从判断卡在哪里。
            printed = "".join(part.decode("utf-8", "replace") if isinstance(part, bytes) else (part or "")
                              for part in (exc.stdout, exc.stderr)).strip()
            return 124, f'{printed}\n… timed out after {timeout} s'.strip()
        return result.returncode, (result.stdout + result.stderr).strip()

    def run(arguments, timeout=900):
        code, output = attempt(arguments, timeout)
        require(code == 0, 'operation failed: ' + ' '.join(str(item) for item in arguments[-3:]),
                exit=code, output=output[-2000:])
        return output

    def kit(release=None):
        """manage.sh of a release: the installed kit, or the copy made for a release being installed — an
        upgrade is run with the new release's own kit, and so is its rollback."""
        directory = KIT if release is None else Path(release['kit'])
        return [str(directory / 'manage.sh'), '--env', str(answers)]

    def manage(command, *arguments, release=None):
        return json.loads([line for line in run(kit(release) + [command, *arguments]).splitlines()
                           if line.startswith('{')][-1])

    def https(zone, method, path, raw=b'', headers=None):
        """One HTTPS request from the host through a published gateway port, verifying the fixture CA and name."""
        request = [f'{method} {path} HTTP/1.1', f'Host: {hosts[zone]}', 'Connection: close',
                   'Content-Length: ' + str(len(raw))]
        request += [f'{name}: {value}' for name, value in (headers or {}).items()]
        with socket.create_connection(('127.0.0.1', int(values[zone.upper() + '_PORT'])), timeout=15) as plain:
            with context.wrap_socket(plain, server_hostname=hosts[zone]) as tls:
                tls.sendall(('\r\n'.join(request) + '\r\n\r\n').encode() + raw)
                response = http.client.HTTPResponse(tls)
                response.begin()
                payload = response.read()
                return response.status, payload, response.msg.get_all('Set-Cookie') or []

    session = {}

    def sign_in():
        # The synthetic QA administrator was created by gateway_health.py, which leaves its password file for
        # the scripts that follow (the fixture directory is private and removed with the fixture).
        password = (root / 'qa-admin-password').read_text().strip()
        status, _, cookies = https('admin', 'POST', '/v1/auth/login',
                                   json.dumps({'username': 'admin', 'password': password}).encode())
        require(status == 200 and cookies,
                f'the local administrator could not sign in at the management console: HTTP {status}')
        # Production issues an HttpOnly cookie session (never a bearer token); only the cookie pair is echoed back.
        return {'Cookie': '; '.join(item.split(';', 1)[0].strip() for item in cookies)}

    def call(method, path, body=None):
        """A request to the management API with the administrator's cookie session. A session that is no longer
        accepted is reported as such, never silently replaced: that it survives is one of the checks."""
        headers = {**session, **({} if method == 'GET' else {'X-SFSS-CSRF': '1'})}
        status, payload, _ = https('admin', method, path, b'' if body is None else json.dumps(body).encode(), headers)
        return status, json.loads(payload) if payload else {}

    def readiness():
        try:
            status, payload, _ = https('admin', 'GET', '/ready')
            return status, json.loads(payload) if payload else {}
        except (OSError, http.client.HTTPException, ValueError):
            return 0, {}

    def wait_ready():
        deadline = time.monotonic() + 420
        status, body = 0, {}
        while time.monotonic() < deadline:
            status, body = readiness()
            if status == 200 and body.get('status') == 'ready':
                return body
            time.sleep(3)
        raise RuntimeError(f'the admin portal did not report ready: HTTP {status} {body}')

    def running():
        """(release ID, application version) of the running core: the first is its configuration's, the second
        is baked into the code of its image."""
        status, body = readiness()
        require(status == 200 and body.get('status') == 'ready', 'the core is not ready', http=status, ready=body)
        status, metrics, _ = https('admin', 'GET', '/metrics')
        match = re.search(rb'sfss_build_info\{version="([^"]+)"', metrics)
        require(status == 200 and match, 'the core does not report sfss_build_info', http=status)
        return body['configuration']['release_id'], match.group(1).decode()

    def core_container():
        """The core container: the image it was created from, its restart count, its state and its last log
        lines. None when there is no core container."""
        listing = [line.strip() for line in run(dc + ['ps', '-q', 'core']).splitlines() if line.strip()]
        if not listing:
            return None
        identifier = listing[-1]
        restarts, state = run(['docker', 'inspect', identifier, '--format', '{{.RestartCount}} {{.State.Status}}']).split()
        return {'image': run(['docker', 'inspect', identifier, '--format', '{{.Config.Image}}']).strip(),
                'restarts': int(restarts), 'state': state,
                'log': attempt(['docker', 'logs', '--tail', '8', identifier])[1][-800:]}

    def await_start(release_id):
        """Wait for the release to serve, as stack.sh waits for its containers to become healthy — but without
        its patience: stack.sh waits out a 480 s health deadline, three restarts are enough to know here."""
        deadline, seen = time.monotonic() + 240, None
        while time.monotonic() < deadline:
            status, body = readiness()
            if status == 200:
                return 'ready', seen
            seen = core_container()
            if seen and seen['restarts'] >= 3:
                return 'restart loop', seen
            time.sleep(3)
        return 'not ready in time', seen

    def start(release):
        """What ``manage.sh up`` does — the strict preflight, then the containers — with the fixture's Compose
        override, as every script here starts the fixture."""
        manage('preflight', release=release)
        run(dc + ['up', '-d', '--pull', 'never', '--no-build'])
        wait_ready()

    def files():
        """The files that carry a release: the image lock, the rendered environment, the sealed gateway
        configuration and the answers."""
        return {**{name: (config / name).read_bytes() for name in FILES}, 'answers.env': answers.read_bytes()}

    def lock():
        return json.loads((config / 'images.lock.json').read_text())

    def rendered(release=None):
        """The access policy as the host holds it: the database record, the admin gateway rendered from it, the
        core's allowlist, and the seal over the rendered configuration."""
        recorded = json.loads((config / 'deployment.lock.json').read_text())
        core = dict(line.split('=', 1) for line in (config / 'core.env').read_text().splitlines())
        return {'record': manage('show-access-policy', release=release)['management_source_cidrs'],
                'gateway': sorted(re.findall(r'(?m)^ {0,4}allow ([^;]+);', (config / 'admin.conf').read_text())),
                'core': core['SFSS_ADMIN_SOURCE_CIDRS'].split(','),
                'sealed': recorded['core.env'] == hashlib.sha256((config / 'core.env').read_bytes()).hexdigest()}

    def zone_gateway():
        """The source networks the download portal's gateway allows, rendered from the database record."""
        return sorted(re.findall(r'(?m)^ {0,4}allow ([^;]+);', (config / f'{download_zone}.conf').read_text()))

    def state(tokens):
        """What must survive a release change, read from the running core through the admin gateway, plus the
        file downloaded with the service tokens issued before the change."""
        status, overview = call('GET', '/v1/admin/overview')
        require(status == 200, 'the console overview was not answered', http=status, reply=overview)
        status, sessions = call('GET', '/v1/admin/sessions')
        require(status == 200, 'the session list was not answered', http=status, reply=sessions)
        status, events = call('GET', '/v1/admin/audit')
        require(status == 200, 'the audit log was not answered', http=status, reply=events)
        status, me = call('GET', '/v1/me')
        require(status == 200 and me.get('username') == 'admin',
                'the administrator session signed in before the release change is no longer accepted', http=status, reply=me)
        status, access = call('GET', '/v1/admin/access-policy')
        status, network = call('GET', '/v1/admin/network-policy')
        status, mail = call('GET', '/v1/admin/approval-workflow')
        require(status == 200 and access.get('recorded') and network.get(leg['upload_key'])
                and 'password_file_present' in mail,
                'an allowlist or the mail password state was not answered', http=status)
        status, payload, _ = https(download_zone, 'GET', f'{route}/{probe}/download',
                                   headers={'Authorization': 'Bearer ' + tokens[download_zone]})
        require(status == 200, f'the file uploaded before does not download from the {download_zone} portal: HTTP {status}',
                reply=payload[:300])
        return {
            'accounts': sorted((row['username'], row['principal_type'], row['role'], bool(row['enabled']),
                                bool(row['local_account']), bool(row['global_admin'])) for row in overview['users']),
            'files': sorted((row['id'], row['uploader'], row['filename'], row['size'], row['state'])
                            for row in (overview['objects'] if inbound else overview['outbound_objects'])),
            'counts': {name: overview['counts'][name] for name in ('users', 'objects', 'bytes')},
            'sessions': sorted((row['username'], row['zone'], row['created_at'], row['expires_at'], row['last_seen_at'])
                               for row in sessions['sessions']),
            'idle': sessions['idle_ttl_seconds'],
            'audit': sorted((row['id'], row['action'], row['actor'], row['outcome'], row['details'])
                            for row in events['events']),
            'chain': overview['audit_chain'],
            'access': access,
            'upload_sources': network[leg['upload_key']],
            'mail_password_file': mail['password_file_present'],
            'names': {action: me['labels']['audit_actions'].get(action) for action in (UPGRADED, ROLLED_BACK)},
            'download': hashlib.sha256(payload).hexdigest(),
        }

    def survived(before, after, moment, access):
        """Everything read before a release change reads the same after it. Sessions count while they are alive
        by their own timestamps; audit events may scroll out of the console's window of 500, never change."""
        for key in ('accounts', 'files', 'counts', 'upload_sources', 'mail_password_file', 'names') + (('access',) if access else ()):
            require(before[key] == after[key], f'{moment}: {key} are not as they were',
                    before=before[key], after=after[key])
        now = int(time.time())
        alive = {(row[0], row[1], row[2]) for row in before['sessions']
                 if row[3] > now and row[4] > now - before['idle']}
        listed = {(row[0], row[1], row[2]) for row in after['sessions']}
        require(alive <= listed, f'{moment}: sessions that were still alive are gone', missing=sorted(alive - listed))
        oldest = after['audit'][0][0]
        window = {event[0]: event for event in after['audit']}
        changed = [event for event in before['audit'] if event[0] >= oldest and window.get(event[0]) != event]
        scrolled = [event[0] for event in before['audit'] if event[0] < oldest]
        require(not changed and not (scrolled and len(after['audit']) < 500),
                f'{moment}: the audit log older than the release change is not intact', changed=changed[:5], scrolled=scrolled[:5])
        require(after['chain']['events'] > before['chain']['events'],
                f'{moment}: the audit chain covers fewer events than before', before=before['chain'], after=after['chain'])
        require(after['download'] == before['download'] == digest,
                f'{moment}: the file no longer downloads with its SHA-256', download=after['download'])

    def changes(snapshot):
        """[(action, previous release, release)] of the release changes in the audit log, oldest first."""
        return [(event[1], json.loads(event[4])['previous'], json.loads(event[4])['release'])
                for event in snapshot['audit'] if event[1] in (UPGRADED, ROLLED_BACK)]

    def approval():
        """Outbound only: the one-level workflow whose approver is the local administrator, and the outbound policy
        that uses it (the policy accepts the workflow provider only once a workflow can be used)."""
        status, payload = call('PUT', '/v1/admin/approval-workflow', {
            'enabled': True, 'name': '发布升级演练', 'remind_after_minutes': 60, 'remind_repeat_minutes': 0,
            'level_names': ['一级'], 'levels': [{'name': '一级', 'approvers': ['admin']}],
            'email': {'notify': False, 'host': '', 'port': 587, 'security': 'starttls', 'username': '', 'sender': '',
                      'portal_url': ''}})
        require(status == 200 and [level.get('approvers') for level in payload.get('workflow', {}).get('levels', [])] == [['admin']],
                'the approval workflow could not be saved with the local administrator as its approver',
                http=status, reply=payload)
        status, payload = call('PUT', '/v1/admin/outbound-policy', {
            'enabled': True, 'approval_provider': 'workflow', 'approval_timeout_hours': 72, 'download_ttl_hours': 168})
        require(status == 200 and payload.get('enabled') in (1, True) and payload.get('approval_provider') == 'workflow',
                'the outbound policy could not be enabled with the in-platform workflow', http=status, reply=payload)

    def provision():
        """A service identity with a token per zone. The host is admitted as an upload source when the SSO flow
        has not done it: without it nobody has provisioned the upload source networks."""
        settings = json.loads((root / 'qa.json').read_text())
        key = leg['upload_key']
        status, policy = call('GET', '/v1/admin/network-policy')
        require(status == 200, 'the upload source networks could not be read', http=status)
        missing = [network for network in settings['upload_cidrs'] if network not in policy[key]]
        if missing:
            status, payload = call('PUT', '/v1/admin/network-policy', {key: policy[key] + missing})
            require(status == 200, 'the host could not be admitted as an upload source', http=status, reply=payload)
        if not inbound:
            approval()
        status, payload = call('POST', '/v1/admin/service-identities', {'username': ACCOUNT})
        require(status == 201, 'the service identity was not created', http=status, reply=payload)
        tokens = {}
        for zone, permission in ((upload_zone, leg['upload_permission']), (download_zone, leg['download_permission'])):
            status, payload = call('POST', '/v1/admin/service-tokens',
                                   {'username': ACCOUNT, 'zone': zone, 'label': 'release upgrade smoke',
                                    'permissions': [permission], 'expires_hours': 2})
            require(status == 201 and payload.get('token'), f'no {zone} service token was issued', http=status, reply=payload)
            tokens[zone] = payload['token']
        return tokens

    def upload(tokens):
        """A clean file of more than one part, uploaded at the upload portal; waits until it is released (inbound) or,
        outbound, until it waits for approval — which the administrator then gives through the management console."""
        auth = {'Authorization': 'Bearer ' + tokens[upload_zone]}
        data = b'Synthetic QA file for the in-place release upgrade; it carries no marker of any kind.\n' * 14000
        digest = hashlib.sha256(data).hexdigest()
        status, payload, _ = https(upload_zone, 'POST', '/v1/uploads', json.dumps({
            'direction': mode, 'filename': FILENAME, 'total_size': len(data), 'expected_sha256': digest}).encode(), auth)
        require(status == 201, 'the upload session was not accepted', http=status, reply=payload[:300])
        upload_id, chunk = json.loads(payload)['id'], json.loads(payload)['chunk_size']
        for part, offset in enumerate(range(0, len(data), chunk), 1):
            block = data[offset:offset + chunk]
            status, payload, _ = https(upload_zone, 'PUT', f'/v1/uploads/{upload_id}/parts/{part}', block,
                                       {**auth, 'X-Part-SHA256': hashlib.sha256(block).hexdigest()})
            require(status == 200, f'part {part} of the upload was not accepted', http=status, reply=payload[:300])
        status, payload, _ = https(upload_zone, 'POST', f'/v1/uploads/{upload_id}/complete', headers=auth)
        require(status == 202, 'the upload was not queued for scanning', http=status, reply=payload[:300])
        identifier, deadline = json.loads(payload)['id'], time.monotonic() + 180
        wanted, failed = (('released', ('rejected', 'quarantined')) if inbound else
                          ('pending_approval', ('quarantined', 'approval_rejected', 'expired')))
        while True:
            status, payload, _ = https(upload_zone, 'GET', f'{route}/{identifier}', headers=auth)
            require(status == 200, 'the uploaded file has no metadata', http=status, reply=payload[:300])
            current = json.loads(payload)['state']
            if current == wanted:
                break
            require(current not in failed and time.monotonic() < deadline,
                    'the clean file was not ' + ('released' if inbound else 'set to wait for approval'), state=current)
            time.sleep(2)
        if not inbound:
            status, payload, _ = https('admin', 'POST', f'/v1/outbound/{identifier}/decision',
                                       json.dumps({'approved': True, 'comment': 'approved by the release upgrade smoke'}).encode(),
                                       {**session, 'X-SFSS-CSRF': '1'})
            require(status == 200 and json.loads(payload).get('state') == 'released_to_green',
                    'the administrator did not approve the transfer through the management console', http=status, reply=payload[:300])
        return identifier, digest, len(data)

    wait_ready()
    installed = lock()
    original = manage('show-access-policy')
    require(original.get('recorded'), 'deploy must record the access policy before an upgrade can be exercised',
            reply=original)
    session.update(sign_in())
    tokens = provision()
    probe, digest, size = upload(tokens)
    before = state(tokens)
    require((probe, ACCOUNT, FILENAME, size, released) in before['files'] and before['download'] == digest,
            'the file uploaded before the upgrade is not listed as released and does not download with its SHA-256',
            files=before['files'], download=before['download'])
    passed(f'a file uploaded by a service identity is released and downloads from the {download_zone} portal with its SHA-256')

    # 1. The build workstation makes two releases from this source.
    suffix = project.rsplit('-', 1)[-1]
    working = build_release(root, answers, installed, 'qa-inplace-working-' + suffix, False, record, direction['image_prefix'])
    broken = build_release(root, answers, installed, 'qa-inplace-broken-' + suffix, True, record, direction['image_prefix'])
    exported = [json.loads(Path(release['lock']).read_text()) for release in (working, broken)]
    cores = {installed['CORE_IMAGE'], *(item['CORE_IMAGE'] for item in exported)}
    require(len(cores) == 3 and all(item['UPDATER_IMAGE'] == installed['UPDATER_IMAGE'] for item in exported)
            and all(item['source_sha256'] != installed['source_sha256'] for item in exported),
            'the releases were not built from their own source with only the core image differing',
            updater=[item['UPDATER_IMAGE'] for item in exported], installed=installed['UPDATER_IMAGE'], cores=sorted(cores))
    passed('two releases were built and exported, each from its own copy of this source; '
           'only the core image differs from the installed release')

    # 2. With the core stopped: what is refused before anything changes, then the upgrade.
    answers_before, files_before = answers.read_text(), files()
    stopped_at = time.monotonic()
    run(dc + ['stop'])
    stopped = time.monotonic()
    code, output = attempt(kit() + ['upgrade-release', '--image-lock', working['lock'], '--expected-sha256', working['sha256']])
    require(code != 0 and "run the new release's own kit" in output and files() == files_before,
            "the installed release's kit was not refused for a release built from other source",
            exit=code, output=output[-800:])
    code, output = attempt(kit(working) + ['upgrade-release', '--image-lock', working['lock'], '--expected-sha256', '0' * 64])
    require(code != 0 and 'SHA-256 mismatch' in output and files() == files_before,
            'an image lock with a wrong digest was not refused', exit=code, output=output[-800:])
    passed("the installed release's kit and a wrong digest are both refused before anything changes")

    # The access policy gets values that are in no answers file, sealed as stack.sh set-access-policy seals it.
    # The portal list is an answers value that render() overlays with the record while compose.env is checked
    # against the answers: an upgrade after a portal list was changed on the host was rolled back on 2026-12-21.
    changed = list(original['management_source_cidrs']) + [EXTRA]
    portal = list(original[f'{download_zone}_portal_cidrs']) + [PORTAL]
    manage('set-access-policy', '--management-cidrs', ','.join(changed),
           f'--{download_zone}-portal-cidrs', ','.join(portal))
    manage('fingerprint')
    backup = root / 'backup-before-upgrade.tar'
    began = time.monotonic()
    upgraded = manage('upgrade-release', '--image-lock', working['lock'], '--expected-sha256', working['sha256'],
                      '--backup-output', str(backup), release=working)
    upgrade_seconds = time.monotonic() - began
    after = lock()
    environment = dict(line.split('=', 1) for line in (config / 'compose.env').read_text().splitlines())
    require((upgraded.get('status'), upgraded.get('previous'), upgraded.get('release'))
            == ('ok', installed['release_id'], working['id'])
            and upgraded.get('preflight', {}).get('production_candidate') is True,
            'upgrade-release did not install the release', reply=upgraded)
    require(after['CORE_IMAGE'] == after['CORE_IMAGE_ID'] == environment['CORE_IMAGE'] == working['core']
            and after['UPDATER_IMAGE'] == installed['UPDATER_IMAGE']
            and all(after[name] == installed[name] for name in ('PYTHON_IMAGE', 'NGINX_IMAGE', 'CLAMAV_IMAGE')),
            'more than the core image changed in the image lock', lock=after)
    lines = answers.read_text().splitlines()
    require([line for line in lines if not line.startswith('SFSS_RELEASE_ID=')]
            == [line for line in answers_before.splitlines() if not line.startswith('SFSS_RELEASE_ID=')]
            and f'SFSS_RELEASE_ID={working["id"]}' in lines,
            'the answers file changed in more than its release ID', answers=lines)
    policy = rendered(working)
    require(policy == {'record': changed, 'gateway': sorted(changed), 'core': changed, 'sealed': True},
            'after the upgrade the access policy is not rendered from the database record and sealed', **policy)
    portal_key = download_zone.upper() + '_PORTAL_CIDRS'
    require(PORTAL in zone_gateway() and environment[portal_key] == ','.join(original[f'{download_zone}_portal_cidrs']),
            'after the upgrade the portal list is not rendered from the database record, or compose.env no longer '
            'holds the answers\' value', gateway=zone_gateway(), compose=environment.get(portal_key))
    require(backup.is_file() and hashlib.sha256(backup.read_bytes()).hexdigest() == upgraded['backup']['sha256'],
            'the data backup taken before the upgrade is missing or differs from its digest', backup=upgraded.get('backup'))
    snapshot = Path(upgraded['snapshot'])
    require(config.parent / 'changes' in snapshot.parents
            and json.loads((snapshot / 'config/images.lock.json').read_text())['release_id'] == installed['release_id'],
            'the snapshot of the previous release is not where upgrade-release reported it', snapshot=str(snapshot))
    passed("upgrade-release took the data backup and the snapshot of the previous release, swapped the core image, "
           "changed the answers' release line, re-rendered management and portal lists from the database's access "
           "policy, resealed and passed the preflight")

    # 3. Started with the new release: what was there before is still there.
    began = time.monotonic()
    start(working)
    print(f'     stopping took {int(stopped - stopped_at)} s, upgrade-release {int(upgrade_seconds)} s, and the preflight, '
          f'start and readiness {int(time.monotonic() - began)} s; the window also held the two refusals and the access '
          'policy change', flush=True)
    core = core_container()
    require(running() == (working['id'], working['id']) and (core['image'], core['restarts']) == (working['core'], 0),
            'the new core image is not the one serving', core=core, ready=readiness()[1].get('configuration'))
    for zone in hosts:
        status, page, _ = https(zone, 'GET', '/')
        require(status == 200 and f'<meta name="sfss-portal" content="{zone}">'.encode() in page,
                f'the {zone} portal does not serve its page at / after the upgrade', http=status)
        status, _, _ = https(zone, 'GET', '/' + zone)
        require(status == 404, f'the {zone} portal still answers at /{zone} after the upgrade', http=status)
    current = state(tokens)
    survived(before, current, 'after the upgrade', access=False)
    require(current['access']['management_source_cidrs'] == changed,
            'the console does not show the access policy recorded in the database', access=current['access'])
    recorded = [event for event in current['audit'] if event[1] == UPGRADED]
    require(changes(current) == [(UPGRADED, installed['release_id'], working['id'])] and len(recorded) == 1
            and (recorded[0][2], recorded[0][3]) == ('system', 'success')
            and json.loads(recorded[0][4]).get('backup_sha256') == upgraded['backup']['sha256'],
            'the audit log does not hold the upgrade as the system recorded it, with the backup digest',
            events=changes(current))
    require(all(current['names'].values()), 'the console has no display name for the release audit actions',
            names=current['names'])
    fresh = sign_in()
    status, payload, _ = https('admin', 'GET', '/v1/me', headers=fresh)
    require(status == 200 and json.loads(payload).get('username') == 'admin',
            'the unchanged administrator password no longer signs in', http=status)
    passed('the new core image is serving: /ready and /metrics both name the new release, the container runs it, '
           'every portal answers')
    passed('accounts, sessions, files and the upload source allowlist are as they were; the session signed in before '
           'the upgrade and the unchanged password both still sign in')
    passed("the audit log older than the upgrade is intact, records the upgrade with the data backup's digest, "
           "and the console names the new audit actions")

    # 4. A release whose core cannot start: the rollback puts the working release back.
    kept = state(tokens)
    run(dc + ['stop'])
    second = manage('upgrade-release', '--image-lock', broken['lock'], '--expected-sha256', broken['sha256'],
                    '--backup-output', str(root / 'backup-before-broken.tar'), release=broken)
    manage('preflight', release=broken)                    # the offline checks pass: sfss-admin in that image works
    began = time.monotonic()
    code, output = attempt(dc + ['up', '-d', '--pull', 'never', '--no-build'], timeout=240)
    verdict, seen = await_start(broken['id'])
    require(verdict == 'restart loop' and seen['image'] == broken['core'] and 'this core does not start' in seen['log'],
            'the broken release did not fail the way it was made to', verdict=verdict, compose_exit=code,
            compose=output[-600:], core=seen)
    passed('a release whose core exits at startup passes every offline check and fails only when started: '
           'its container keeps restarting')
    print(f'     compose up exited {code}; the core container was {seen["state"]} with {seen["restarts"]} restarts '
          f'after {int(time.monotonic() - began)} s; its last log line: '
          f'{seen["log"].strip().splitlines()[-1] if seen["log"].strip() else "(none)"}', flush=True)
    rolled = manage('rollback-release', '--snapshot', second['snapshot'], release=broken)
    require((rolled.get('status'), rolled.get('previous'), rolled.get('release'), rolled.get('problems'))
            == ('rolled back', broken['id'], working['id'], []),
            'rollback-release did not put the previous release back', reply=rolled)
    snapshot, restored = Path(second['snapshot']), files()
    require(all(restored[name] == (snapshot / 'config' / name).read_bytes() for name in FILES)
            and restored['answers.env'] == (snapshot / 'answers.env').read_bytes(),
            'the rollback did not restore the configuration and the answers exactly as they were before this upgrade')
    manage('preflight', release=broken)                    # stack.sh goes on with the kit that ran the upgrade
    run(dc + ['up', '-d', '--pull', 'never', '--no-build'])
    wait_ready()
    core = core_container()
    require(running() == (working['id'], working['id']) and core['image'] == working['core'],
            'the previous release is not the one serving after the rollback', core=core)
    current = state(tokens)
    survived(kept, current, 'after the rollback', access=True)
    require(changes(current) == [(UPGRADED, installed['release_id'], working['id']),
                                 (UPGRADED, working['id'], broken['id']),
                                 (ROLLED_BACK, broken['id'], working['id'])],
            'the audit log does not show the failed upgrade followed by its rollback', events=changes(current))
    passed('rollback-release restored the configuration and the answers exactly as they were; '
           'the previous release is serving again')
    passed('after the rollback accounts, sessions, files, both allowlists and the audit log are as they were, '
           'and the rollback is in the audit log')

    # 5. The access policy goes back to what it was, with the upgraded release's own kit.
    kept = state(tokens)
    run(dc + ['stop'])
    original_networks = list(original['management_source_cidrs'])
    manage('set-access-policy', '--management-cidrs', ','.join(original_networks),
           f'--{download_zone}-portal-cidrs', ','.join(original[f'{download_zone}_portal_cidrs']), release=working)
    manage('fingerprint', release=working)
    start(working)
    policy = rendered(working)
    require(policy == {'record': original_networks, 'gateway': sorted(original_networks),
                       'core': original_networks, 'sealed': True} and PORTAL not in zone_gateway(),
            'the access policy was not restored', portal=zone_gateway(), **policy)
    current = state(tokens)
    survived(kept, current, 'after the access policy was restored', access=False)
    require(current['access']['management_source_cidrs'] == original_networks and running()[0] == working['id'],
            'the access policy or the release is not as expected at the end', access=current['access'])
    passed("the access policy is back to what it was, changed and resealed with the upgraded release's own kit; "
           'accounts, sessions, files and the audit log are as they were')
    record.write_text(json.dumps({'tags': json.loads(record.read_text())['tags'],
                                  'running': {'release': working['id'], 'kit': working['kit']}}))
    print(f'ALL {count} CHECKS PASSED in {int(time.monotonic() - started)} s: in-place release upgrade with the data '
          f'kept, and the rollback of a core that cannot start. The fixture now runs {working["id"]}; data backups: '
          f'{backup.name}, backup-before-broken.tar', flush=True)


if __name__ == '__main__':
    verify(*sys.argv[1:])
