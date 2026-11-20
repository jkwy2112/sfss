"""Fixed-operation ClamAV updater; no shell or caller-controlled arguments."""
import hashlib
import json
import shutil
import tarfile
import tempfile
from pathlib import Path
import os
import socket
import socketserver
import signal
import subprocess
import threading
import time
import uuid

SOCKET = '/run/sfss-updater/updater.sock'
DATABASE = Path('/var/lib/clamav')
MAX_DATABASE_BYTES = 512 * 1024 * 1024
DATABASE_NAMES = {'main.cvd', 'daily.cvd', 'bytecode.cvd'}
COMMAND = ['/usr/bin/freshclam', '--stdout', '--config-file=/etc/sfss/freshclam.conf']


def request(action):
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(5)
        connection.connect(SOCKET)
        connection.sendall(json.dumps({'action': action}).encode() + b'\n')
        with connection.makefile('rb') as stream:
            response = stream.readline(128 * 1024)
        if not response.endswith(b'\n'):
            raise OSError('invalid updater response')
        return json.loads(response)


def upload(stream, name, size):
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(30)
        connection.connect(SOCKET)
        connection.sendall(json.dumps({'action': 'upload', 'name': name, 'size': size}).encode() + b'\n')
        with connection.makefile('rb') as response_stream:
            ready = json.loads(response_stream.readline(128 * 1024))
            if not ready.get('accepted'):
                return ready
            remaining = size
            deadline = time.monotonic() + 600
            while remaining:
                if time.monotonic() >= deadline:
                    raise OSError('database upload timed out')
                block = stream.read(min(65536, remaining))
                if not block:
                    raise ValueError('database upload shorter than Content-Length')
                connection.sendall(block)
                remaining -= len(block)
            response = response_stream.readline(128 * 1024)
            if not response.endswith(b'\n'):
                raise OSError('incomplete updater upload response')
            return json.loads(response)


def database_version(path):
    with path.open('rb') as stream:
        header = stream.read(512).decode('ascii').strip(' \0')
    fields = header.split(':')
    if not header.startswith('ClamAV-VDB:') or len(fields) < 9 or not fields[2].isdigit():
        raise ValueError('invalid ClamAV database header')
    return int(fields[2])


def archive_database_type(path):
    total = 0
    infos = set()
    with path.open('rb') as stream:
        stream.seek(512)
        with tarfile.open(fileobj=stream, mode='r|gz') as archive:
            for index, member in enumerate(archive):
                if index >= 200000 or not member.isfile() or '/' in member.name or '\\' in member.name:
                    raise ValueError('unsupported database archive member')
                total += member.size
                if total > 2 * 1024 * 1024 * 1024:
                    raise ValueError('database archive exceeds expanded size limit')
                if member.name.endswith('.info'):
                    infos.add(member.name)
    if len(infos) != 1:
        raise ValueError('database archive identity is missing or ambiguous')
    return infos.pop().removesuffix('.info')


class Updater:
    def __init__(self):
        self.lock = threading.Lock()
        self.state = {'available': True, 'job_id': None, 'status': 'idle', 'started_at': None, 'finished_at': None, 'log': '', 'error': None}

    def handle(self, action):
        with self.lock:
            if action == 'start' and self.state['status'] != 'running':
                self.state = {'available': True, 'job_id': uuid.uuid4().hex, 'status': 'running', 'started_at': int(time.time()), 'finished_at': None,
                              'log': '', 'error': None}
                threading.Thread(target=self.run, daemon=False).start()
            elif action not in ('start', 'status'):
                return {'error': 'unsupported operation'}
            return dict(self.state)

    def receive_upload(self, name, size, stream, ready):
        if name not in DATABASE_NAMES or type(size) is not int or not 512 <= size <= MAX_DATABASE_BYTES:
            return {'accepted': False, 'http_status': 400, 'error': 'invalid official database name or size'}
        with self.lock:
            if self.state['status'] == 'running':
                return {'accepted': False, 'http_status': 409, 'error': 'a database update is already running',
                        'update': dict(self.state)}
            self.state = {'available': True, 'job_id': uuid.uuid4().hex, 'status': 'running',
                          'started_at': int(time.time()), 'finished_at': None, 'log': 'Receiving official database upload',
                          'error': None, 'database_name': name, 'sha256': None}
            snapshot = dict(self.state)
        staging = None
        try:
            if shutil.disk_usage(DATABASE).free < size + 64 * 1024 * 1024:
                raise ValueError('insufficient free disk space for database upload')
            staging = tempfile.TemporaryDirectory(prefix='.sfss-upload-', dir=DATABASE)
            path = Path(staging.name) / name
            ready({'accepted': True, 'update': snapshot})
            digest = hashlib.sha256()
            remaining = size
            deadline = time.monotonic() + 600
            with path.open('xb') as output:
                while remaining:
                    if time.monotonic() >= deadline:
                        raise ValueError('database upload exceeded time limit')
                    block = stream.read(min(65536, remaining))
                    if not block:
                        raise ValueError('database upload was interrupted')
                    output.write(block)
                    digest.update(block)
                    remaining -= len(block)
                output.flush()
                os.fsync(output.fileno())
            with self.lock:
                self.state.update(log='Upload received; verifying official signature and database load',
                                  sha256=digest.hexdigest())
                snapshot = dict(self.state)
            threading.Thread(target=self.install_upload, args=(name, path, staging), daemon=False).start()
            staging = None  # Ownership passed to the verification worker.
            return {'accepted': True, 'update': snapshot}
        except Exception as exc:
            with self.lock:
                self.state.update(status='failed', error=str(exc)[:500], finished_at=int(time.time()))
                snapshot = dict(self.state)
            return {'accepted': False, 'http_status': 400, 'error': str(exc)[:500], 'update': snapshot}
        finally:
            if staging is not None:
                staging.cleanup()

    def checked_command(self, command, timeout):
        with tempfile.TemporaryFile() as output:
            process = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT,
                                       env={'PATH': '/usr/bin:/bin', 'HOME': '/tmp'})
            deadline = time.monotonic() + timeout
            try:
                while process.poll() is None:
                    if os.fstat(output.fileno()).st_size > 1024 * 1024 or time.monotonic() >= deadline:
                        raise ValueError('database verification exceeded resource limit')
                    time.sleep(0.1)
                size = os.fstat(output.fileno()).st_size
                detail = os.pread(output.fileno(), 12000, max(0, size - 12000)).decode('utf-8', 'replace')
                if process.returncode != 0:
                    raise ValueError('database verification failed: ' + detail[-1000:])
                return detail
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()

    def install_upload(self, name, path, staging):
        status, error, log = 'failed', None, ''
        try:
            verified = self.checked_command(['/usr/bin/sigtool', '--info', str(path)], 120)
            if 'Verification OK' not in verified:
                raise ValueError('official database signature verification failed')
            identity = archive_database_type(path)
            if identity != name.removesuffix('.cvd'):
                raise ValueError('database content does not match the selected filename')
            version = database_version(path)
            current = []
            for suffix in ('.cvd', '.cld'):
                existing = DATABASE / (identity + suffix)
                if existing.exists():
                    current.append(database_version(existing))
            if current and version < max(current):
                raise ValueError('database version rollback is forbidden')
            empty = Path(staging.name) / 'empty'
            empty.touch()
            log = self.checked_command(['/usr/bin/clamscan', '--database=' + str(path), '--no-summary', str(empty)], 480)
            target = DATABASE / name
            old_cld = DATABASE / (identity + '.cld')
            # Publish the validated CVD before removing CLD, so a concurrent
            # clamd self-check never observes a missing database of this type.
            os.replace(path, target)
            try:
                directory = os.open(DATABASE, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
                if old_cld.exists():
                    old_cld.unlink()
            except OSError:
                log += '\nValidated CVD installed; old CLD cleanup deferred'
            status = 'succeeded'
            log += f'\nInstalled official {name}, database version {version}; ClamAV reloads within 30 seconds'
        except Exception as exc:
            error = str(exc)[:1000]
            log = 'Upload rejected; previously installed databases retained'
        finally:
            staging.cleanup()
            with self.lock:
                self.state.update(status=status, error=error, log=log[-12000:], finished_at=int(time.time()))

    def run(self):
        # A temporary file keeps subprocess pipe output from blocking; reads are bounded.
        import tempfile
        status, error, log = 'failed', None, ''
        try:
            with tempfile.TemporaryFile() as output:
                process = subprocess.Popen(COMMAND, stdout=output, stderr=subprocess.STDOUT,
                                           env={'PATH': '/usr/bin:/bin', 'HOME': '/tmp'})
                deadline = time.monotonic() + 600
                while process.poll() is None:
                    size = os.fstat(output.fileno()).st_size
                    log = os.pread(output.fileno(), 12000, max(0, size - 12000)).decode('utf-8', 'replace')
                    with self.lock:
                        self.state['log'] = log
                    if size > 1024 * 1024 or time.monotonic() >= deadline:
                        process.kill()
                        process.wait()
                        raise RuntimeError('update exceeded time or output limit')
                    time.sleep(0.2)
                size = os.fstat(output.fileno()).st_size
                log = os.pread(output.fileno(), 12000, max(0, size - 12000)).decode('utf-8', 'replace')
                status = 'succeeded' if process.returncode == 0 else 'failed'
                error = None if process.returncode == 0 else f'freshclam exited with status {process.returncode}'
        except Exception as exc:
            error = str(exc)[:500]
        finally:
            with self.lock:
                self.state.update(status=status, error=error, log=log, finished_at=int(time.time()))


def main():
    os.umask(0o077)
    updater = Updater()
    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            self.connection.settimeout(30)
            try:
                data = self.rfile.readline(1024)
                if not data.endswith(b'\n'):
                    return
                document = json.loads(data)
                def reply(result):
                    self.wfile.write(json.dumps(result, ensure_ascii=False).encode() + b'\n')
                    self.wfile.flush()
                if document.get('action') == 'upload':
                    result = updater.receive_upload(document.get('name'), document.get('size'), self.rfile, reply)
                else:
                    result = updater.handle(document.get('action'))
                reply(result)
            except (OSError, ValueError, AttributeError):
                return
    if os.path.exists(SOCKET):
        os.unlink(SOCKET)
    class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = False
        def __init__(self, *args):
            self.slots = threading.BoundedSemaphore(8)
            super().__init__(*args)
        def process_request(self, connection, address):
            if not self.slots.acquire(blocking=False):
                self.shutdown_request(connection)
                return
            try:
                super().process_request(connection, address)
            except Exception:
                self.slots.release()
                raise
        def process_request_thread(self, connection, address):
            try:
                super().process_request_thread(connection, address)
            finally:
                self.slots.release()
    with Server(SOCKET, Handler) as server:
        def stop(signum, frame):
            # shutdown must run outside serve_forever's thread. The non-daemon
            # update worker drains its bounded job before Python exits.
            threading.Thread(target=server.shutdown, daemon=True).start()
        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        server.serve_forever()


if __name__ == '__main__':
    main()
