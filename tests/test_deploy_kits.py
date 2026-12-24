"""Deployment kits (stack.py, keycloak.py, deploy_common.py): no Docker required.

Real OpenSSL stands in for the enterprise CA so keys, CSRs, chain validation and the AD CS
round trip are exercised for real. The Keycloak admin API is emulated by a local HTTPS server,
which drives the client-provisioning logic end to end.
"""
import base64
import contextlib
import datetime
import hashlib
import http.server
import importlib.util
import io
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
import uuid
from unittest.mock import patch
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    """与部署脚本相同的方式登记到 sys.modules：脚本内部再加载共享模块时拿到的是同一个对象。"""
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, ROOT / path)
        sys.modules[name] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sys.modules[name])
    return sys.modules[name]


COMMON = load("sfss_deploy_common", "deploy/deploy_common.py")
STACK = load("production_stack", "deploy/docker-production-inbound/stack.py")
KEYCLOAK = load("standalone_keycloak", "deploy/keycloak-standalone/keycloak.py")
assert COMMON.DeployError is KEYCLOAK.DeployError is STACK.DeployError


def write_answers(path, values):
    path.write_text("".join(f"{key}={value}\n" for key, value in values.items()))
    return path


def text(*args):
    return COMMON.openssl(*args).stdout.decode()


def undefined_names(path):
    """列出脚本里“被引用但在作用域链上没有定义”的名字（模块、外层函数、内建）。

    部署脚本与冒烟脚本不会被测试导入执行，NameError 只会在部署或冒烟跑到那一步时才暴露
    （冒烟编排就曾因一个未定义的名字在第一步起不来）。这里按 symtable 的作用域信息做静态检查。
    """
    import builtins
    import symtable
    implicit = set(dir(builtins)) | {"__file__", "__name__", "__doc__", "__package__", "__builtins__",
                                     "__spec__", "__loader__", "__class__"}
    root = symtable.symtable(Path(path).read_text(encoding="utf-8"), str(path), "exec")
    visible = {symbol.get_name() for symbol in root.get_symbols()
               if symbol.is_assigned() or symbol.is_imported() or symbol.is_namespace()} | implicit
    found = []

    def walk(scope, names):
        if scope.get_type() == "function" and not scope.get_name().startswith("__annotate__"):
            for symbol in scope.get_symbols():
                if symbol.is_referenced() and not (symbol.is_assigned() or symbol.is_imported() or symbol.is_parameter()) \
                        and symbol.get_name() not in names:
                    found.append(f"{Path(path).name}: in {scope.get_name()}: {symbol.get_name()}")
        inner = names | ({symbol.get_name() for symbol in scope.get_symbols()
                          if symbol.is_assigned() or symbol.is_imported() or symbol.is_parameter()}
                         if scope.get_type() == "function" else set())
        for child in scope.get_children():
            walk(child, inner)

    walk(root, visible)
    return found


class ScriptStaticChecks(unittest.TestCase):
    def test_deployment_and_smoke_scripts_define_every_name_they_use(self):
        """部署脚本与冒烟脚本不会被测试导入执行：未定义的名字只在部署或冒烟跑到那一步时才暴露。"""
        patterns = ("deploy/docker-production-inbound/*.py", "deploy/docker-production-inbound/smoke-test/*.py",
                    "deploy/keycloak-standalone/*.py", "deploy/docker-unified/*.py", "deploy/*.py")
        files = sorted({path for pattern in patterns for path in ROOT.glob(pattern)})
        self.assertGreaterEqual(len(files), 10)
        self.assertEqual([], [problem for path in files for problem in undefined_names(path)])


class StandInCA:
    """A local CA hierarchy standing in for the enterprise CA."""

    def __init__(self, root):
        self.root = Path(root)

    def ca(self, name, issuer=None, days=5):
        key = self.root / f"{name}.key"
        COMMON.generate_key(key, "rsa-2048")
        cert = self.root / f"{name}.pem"
        extensions = ["basicConstraints=critical,CA:TRUE", "keyUsage=critical,keyCertSign,cRLSign"]
        if issuer:
            csr = self.root / f"{name}.csr"
            COMMON.openssl("req", "-new", "-key", key, "-subj", f"/CN={name}", "-out", csr)
            ext = self.root / f"{name}.ca-ext"
            ext.write_text("\n".join(extensions) + "\n")
            COMMON.openssl("x509", "-req", "-in", csr, "-CA", issuer[0], "-CAkey", issuer[1], "-CAcreateserial",
                           "-days", days, "-extfile", ext, "-out", cert)
        else:
            COMMON.openssl("req", "-x509", "-key", key, "-sha256", "-days", days, "-subj", f"/CN={name}",
                           *(item for pair in extensions for item in ("-addext", pair)), "-out", cert)
        return cert, key

    def issue(self, csr, issuer, hostname, days=30, key_usage="serverAuth", with_san=True):
        ext = self.root / "leaf-ext"
        ext.write_text("basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                       f"extendedKeyUsage={key_usage}\n" + (f"subjectAltName=DNS:{hostname}\n" if with_san else ""))
        leaf = self.root / "leaf.pem"
        COMMON.openssl("x509", "-req", "-in", csr, "-CA", issuer[0], "-CAkey", issuer[1], "-CAcreateserial",
                       "-days", days, "-extfile", ext, "-out", leaf)
        return leaf


class AnswersAndFiles(unittest.TestCase):
    def test_kits_do_not_change_the_process_file_mask(self):
        """部署脚本以子进程方式调用 manage.sh：修改文件掩码会被继承下去，让 prepare 创建的证书目录变得不可进入。"""
        for relative in ("deploy/docker-production-inbound/stack.py", "deploy/keycloak-standalone/keycloak.py",
                         "deploy/docker-production-inbound/manage.py", "deploy/deploy_common.py"):
            with self.subTest(path=relative):
                self.assertNotIn("os.umask(", (ROOT / relative).read_text())

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_read_answers_is_literal_and_rejects_unsafe_input(self):
        path = self.root / "answers.env"
        write_answers(path, {"A": "1", "B": '"quoted"', "C": "x,y=https://h:8443/a"})
        path.write_text("# comment\n" + path.read_text() + "\n\n# trailing\n")
        self.assertEqual({"A": "1", "B": "quoted", "C": "x,y=https://h:8443/a"}, COMMON.read_answers(path))
        for content in ("A=$HOME\n", "A=`id`\n", "A=\"quoted\n", "A=1\nA=2\n", "lower=1\n", "no separator\n"):
            with self.subTest(content=content), self.assertRaisesRegex(COMMON.DeployError, "not allowed|duplicate|KEY=value"):
                path.write_text(content)
                COMMON.read_answers(path)

    def test_private_file_requires_a_private_regular_file_of_sufficient_length(self):
        path = self.root / "secret"
        path.write_text("0123456789abcdef0123456789abcdef\n")
        path.chmod(0o600)
        self.assertEqual("0123456789abcdef0123456789abcdef", COMMON.private_file({"S": str(path)}, "S", minimum=32))
        for content, mode, message in (("short\n", 0o600, "0600, 32-4096"), ("x" * 40 + "\n", 0o644, "mode 0600"),
                                       ("with spaces and long enough to pass the length check\n", 0o600, "non-space")):
            with self.subTest(content=content, mode=oct(mode)):
                path.write_text(content)
                path.chmod(mode)
                with self.assertRaisesRegex(COMMON.DeployError, message):
                    COMMON.private_file({"S": str(path)}, "S", minimum=32)
        with self.assertRaisesRegex(COMMON.DeployError, "absolute path"):
            COMMON.private_file({"S": "relative/secret"}, "S")
        with self.assertRaisesRegex(COMMON.DeployError, "unavailable"):
            COMMON.private_file({"S": str(self.root / "missing")}, "S")

    def test_write_private_creates_private_parents_and_replaces_atomically(self):
        target = self.root / "a/b/secret.txt"
        COMMON.write_private(target, "one\n")
        COMMON.write_private(target, "two\n")
        self.assertEqual("two\n", target.read_text())
        self.assertEqual(0o600, target.stat().st_mode & 0o777)
        self.assertEqual(0o700, target.parent.stat().st_mode & 0o777)

    def test_canonical_dir_rejects_relative_or_linked_paths(self):
        self.assertEqual(self.root, COMMON.canonical_dir({"D": str(self.root)}, "D", must_exist=True))
        link = self.root / "link"
        link.symlink_to(self.root)
        for value in ("relative/dir", str(link), "/definitely/missing/dir"):
            with self.subTest(value=value), self.assertRaises(COMMON.DeployError):
                COMMON.canonical_dir({"D": value}, "D", must_exist=True)

    def test_host_audit_is_read_only_and_reports_findings(self):
        before = sorted(self.root.rglob("*"))
        values = {"A": "1"}
        which = shutil.which
        with patch.object(COMMON.shutil, "which", side_effect=lambda name: None if name == "docker" else which(name)), \
             patch.object(COMMON, "port_in_use", return_value=False):
            findings = COMMON.host_audit(values, [("state", self.root / "state" / "deep")], [("HTTPS", 443)],
                                         [("sso", "sso.example.invalid")], "127.0.0.1", 0)
        self.assertIn(("PASS", "port 443 (HTTPS) is free"), findings)
        self.assertTrue(any(level == "WARN" and "does not resolve" in message for level, message in findings))
        self.assertIn(("FAIL", "Docker is not installed: run 'bootstrap'"), findings)
        self.assertTrue(COMMON.report(findings))
        self.assertEqual(before, sorted(self.root.rglob("*")))          # 体检不创建任何东西


class CertificateRoundTrip(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.ca = StandInCA(self.root)
        self.enterprise = self.ca.ca("Enterprise-Root")
        self.work = self.root / "work"

    def tearDown(self):
        self.tmp.cleanup()

    def test_keys_and_csrs_cover_every_supported_key_type(self):
        for key_type in COMMON.KEY_SIZES:
            with self.subTest(key_type=key_type):
                key = COMMON.generate_key(self.work / f"{key_type}.key", key_type)
                csr = COMMON.request("portal.example.internal", key, "/CN=portal.example.internal/O=Example", self.work / f"{key_type}.req")
                self.assertEqual(0o600, key.stat().st_mode & 0o777)
                self.assertEqual(COMMON.public_key_of(key), text("req", "-in", csr, "-pubkey", "-noout"))
                self.assertIn("DNS:portal.example.internal", text("req", "-in", csr, "-noout", "-text"))
                # RFC2253 按相反顺序列出各属性
                self.assertEqual({"CN=portal.example.internal", "O=Example"},
                                 set(text("req", "-in", csr, "-noout", "-subject", "-nameopt", "RFC2253").strip().split("=", 1)[1].split(",")))
                COMMON.generate_key(key, key_type)                      # 重新生成不报错

    def test_read_certificates_accepts_pem_der_pkcs7_and_base64(self):
        key = COMMON.generate_key(self.work / "k.key", "rsa-2048")
        leaf = self.ca.issue(COMMON.request("sso.example.internal", key, "/CN=sso.example.internal", self.work / "k.req"),
                             self.enterprise, "sso.example.internal")
        expected = COMMON.certificate(leaf.read_text())["fingerprint"]
        der = self.work / "leaf.der"
        COMMON.openssl("x509", "-in", leaf, "-outform", "DER", "-out", der)
        p7 = self.work / "leaf.p7b"
        COMMON.openssl("crl2pkcs7", "-nocrl", "-certfile", leaf, "-outform", "DER", "-out", p7)
        b64 = self.work / "leaf.txt"
        b64.write_bytes(base64.encodebytes(der.read_bytes()))
        for path in (leaf, der, p7, b64):
            with self.subTest(path=path.suffix):
                certificates = COMMON.read_certificates(path)
                self.assertEqual(1, len(certificates))
                self.assertEqual(expected, COMMON.certificate(certificates[0])["fingerprint"])
        with self.assertRaisesRegex(COMMON.DeployError, "not a recognizable"):
            COMMON.read_certificates(self.work / "k.key")

    def test_check_server_certificate_accepts_a_trusted_chain(self):
        key = COMMON.generate_key(self.work / "k.key", "rsa-2048")
        csr = COMMON.request("sso.example.internal", key, "/CN=sso.example.internal", self.work / "k.req")
        leaf = self.ca.issue(csr, self.enterprise, "sso.example.internal")
        facts = COMMON.check_server_certificate(leaf.read_text(), "sso.example.internal", key, self.enterprise[0], 14)
        self.assertEqual(("Enterprise-Root", 30), (facts["issuer"].split("CN=")[1], (facts["not_after"] - facts["not_before"]).days))
        self.assertTrue(facts["server_auth"])
        self.assertFalse(facts["self_signed"])

    def test_check_server_certificate_rejects_every_defect(self):
        key = COMMON.generate_key(self.work / "k.key", "rsa-2048")
        csr = COMMON.request("sso.example.internal", key, "/CN=sso.example.internal", self.work / "k.req")
        trusted = self.ca.issue(csr, self.enterprise, "sso.example.internal").read_text()
        cases = [
            (trusted, "other.example.internal", key, self.enterprise[0], 14, "no subjectAltName"),
            (self.ca.issue(csr, self.ca.ca("Rogue-CA"), "sso.example.internal").read_text(), "sso.example.internal", key,
             self.enterprise[0], 14, "not trusted"),
            (trusted, "sso.example.internal", key, self.enterprise[0], 60, "days of validity remain"),
            (self.ca.issue(csr, self.enterprise, "sso.example.internal", key_usage="clientAuth").read_text(),
             "sso.example.internal", key, self.enterprise[0], 14, "not issued for TLS server"),
            (self.ca.issue(csr, self.enterprise, "sso.example.internal", with_san=False).read_text(),
             "sso.example.internal", key, self.enterprise[0], 14, "no subjectAltName"),
            (trusted, "sso.example.internal", COMMON.generate_key(self.work / "other.key", "rsa-2048"),
             self.enterprise[0], 14, "does not match the private key"),
        ]
        for number, (pem, hostname, candidate_key, ca_file, min_days, message) in enumerate(cases):
            with self.subTest(case=number):
                with self.assertRaisesRegex(COMMON.DeployError, message):
                    COMMON.check_server_certificate(pem, hostname, candidate_key, ca_file, min_days)

    def test_full_chain_appends_intermediates_once_and_never_the_root(self):
        root = self.ca.ca("Enterprise-Root-2")
        intermediate = self.ca.ca("Issuing-CA", issuer=root)
        key = COMMON.generate_key(self.work / "k.key", "rsa-2048")
        leaf = self.ca.issue(COMMON.request("sso.example.internal", key, "/CN=sso.example.internal", self.work / "k.req"),
                             intermediate, "sso.example.internal").read_text()
        bundle = self.root / "trust.pem"
        bundle.write_text(intermediate[0].read_text() + root[0].read_text())
        chain = COMMON.full_chain(leaf, [leaf, intermediate[0].read_text()], bundle)
        self.assertEqual(leaf + intermediate[0].read_text(), chain)
        self.assertNotIn(root[0].read_text(), chain)
        self.assertEqual(chain, COMMON.full_chain(leaf, [leaf], bundle))     # 中间 CA 只在信任包里也一样
        self.assertEqual(leaf, COMMON.full_chain(leaf, [leaf], None))

    def test_adcs_round_trip_from_csr_bundle_to_installed_certificate(self):
        values = {"ADCS_CA_CONFIG": "CA01.corp.example\\Issuing-CA", "ADCS_SERVER_TEMPLATE": "SFSSWebServer",
                  "ADCS_KEY_TYPE": "rsa-2048", "ADCS_SUBJECT_O": "Example", "ADCS_SUBJECT_OU": "IT"}
        entries = [("green", "green.example.internal"), ("landing", "sfss.example.internal")]
        outbox, keystore = self.root / "enrollment/outbox", self.root / "keystore/public"
        manifest = COMMON.adcs_request(outbox, keystore, entries, values, "stack.sh --env answers.env", "trust note")
        self.assertEqual([role for role, _ in entries], [item["role"] for item in manifest])
        batch = (outbox / "submit.cmd").read_bytes()
        self.assertTrue(batch.endswith(b"\r\n"))
        self.assertNotIn(b"\n", batch.replace(b"\r\n", b""))                    # 全文 CRLF
        for fragment in (b'for %%R in (green landing) do (', b'set "CA=CA01.corp.example\\Issuing-CA"',
                         b'set "TEMPLATE=SFSSWebServer"',
                         b'certreq -submit -config "%CA%" -attrib "CertificateTemplate:%TEMPLATE%" "%%R.req" "inbox\\%%R.cer"',
                         b'certreq -retrieve -config "%CA%" ^<RequestId^> "inbox\\%%R.cer"'):
            self.assertIn(fragment, batch)
        guide = (outbox / "README-ADCS.md").read_text()
        for expected in ("SFSSWebServer", "green.example.internal", "landing.req", "trust note", "certs import --inbox"):
            self.assertIn(expected, guide)
        inbox = self.root / "inbox"
        inbox.mkdir()
        for role, hostname in entries:
            leaf = self.ca.issue(outbox / f"{role}.req", self.enterprise, hostname)
            COMMON.openssl("x509", "-in", leaf, "-outform", "DER", "-out", inbox / f"{role}.cer")   # AD CS 常见的 DER 输出
        staged = COMMON.adcs_import(inbox, keystore, entries, self.enterprise[0], 14)
        self.assertEqual([role for role, _ in entries], sorted(staged))
        for role, (pem, key, facts) in staged.items():
            self.assertEqual(0o600, key.stat().st_mode & 0o777)
            COMMON.install_server_certificate(self.root / "tls" / role, pem, key)
            target = self.root / "tls" / role
            self.assertEqual(facts["fingerprint"], COMMON.certificate((target / "server.pem").read_text())["fingerprint"])
            self.assertEqual(0o644, (target / "server.pem").stat().st_mode & 0o777)
            self.assertEqual(0o600, (target / "server-key.pem").stat().st_mode & 0o777)
            COMMON.install_server_certificate(target, pem, key)                # 同一张证书可以重复安装
            other = self.ca.issue(outbox / f"{role}.req", self.enterprise, hostname)
            with self.assertRaisesRegex(COMMON.DeployError, "a different certificate is already installed"):
                COMMON.install_server_certificate(target, other.read_text(), key)

    def test_adcs_import_refuses_missing_or_mismatched_files(self):
        values = {"ADCS_CA_CONFIG": "CA01\\CA", "ADCS_SERVER_TEMPLATE": "T", "ADCS_KEY_TYPE": "rsa-2048"}
        entries = [("green", "green.example.internal")]
        outbox, keystore, inbox = self.root / "outbox", self.root / "keystore", self.root / "inbox"
        COMMON.adcs_request(outbox, keystore, entries, values, "cmd", "note")
        inbox.mkdir()
        with self.assertRaisesRegex(COMMON.DeployError, "no certificate file found"):
            COMMON.adcs_import(inbox, keystore, entries, self.enterprise[0], 14)
        stranger = COMMON.generate_key(self.root / "stranger.key", "rsa-2048")
        (inbox / "green.cer").write_bytes(self.ca.issue(
            COMMON.request("green.example.internal", stranger, "/CN=green.example.internal", self.root / "s.req"),
            self.enterprise, "green.example.internal").read_bytes())
        with self.assertRaisesRegex(COMMON.DeployError, "matches the private key"):
            COMMON.adcs_import(inbox, keystore, entries, self.enterprise[0], 14)
        with self.assertRaisesRegex(COMMON.DeployError, "absolute"):
            COMMON.adcs_import("relative", keystore, entries, self.enterprise[0], 14)
        values["ADCS_SUBJECT_O"] = 'Quoted"Name'
        with self.assertRaisesRegex(COMMON.DeployError, "not allowed in a certificate subject"):
            COMMON.validate_adcs_settings(dict(values, **{"ADCS_CA_CONFIG": "CA", "ADCS_SERVER_TEMPLATE": "T"}))


class LocalHTTPS:
    """A throwaway HTTPS server whose certificate comes from the stand-in CA."""

    def __init__(self, root, ca, hostname, handler):
        key = COMMON.generate_key(Path(root) / "server.key", "rsa-2048")
        cert = StandInCA(root).issue(COMMON.request(hostname, key, f"/CN={hostname}", Path(root) / "server.req"), ca, hostname)
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert), str(key))
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Echo(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"host": self.headers.get("Host"), "path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class HTTPSClient(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.ca = StandInCA(self.root).ca("Enterprise-Root")
        self.server = LocalHTTPS(self.root, self.ca, "sso.example.internal", Echo)

    def tearDown(self):
        self.server.close()
        self.tmp.cleanup()

    def test_https_request_verifies_the_chain_and_sends_the_port_in_host(self):
        status, headers, body, peer = COMMON.https_request("127.0.0.1", self.server.port, "sso.example.internal",
                                                           "/realms/sfss/.well-known/openid-configuration", self.ca[0])
        self.assertEqual((200, {"host": f"sso.example.internal:{self.server.port}",
                                "path": "/realms/sfss/.well-known/openid-configuration"}),
                         (status, json.loads(body)))
        self.assertEqual(29, COMMON.days_left(peer))
        self.assertIn("content-length", headers)
        rogue = StandInCA(self.root).ca("Rogue-CA")[0]
        with self.assertRaises(OSError):
            COMMON.https_request("127.0.0.1", self.server.port, "sso.example.internal", "/", rogue)
        with self.assertRaises(OSError):
            COMMON.https_request("127.0.0.1", self.server.port, "other.example.internal", "/", self.ca[0])
        self.assertTrue(COMMON.port_in_use("127.0.0.1", self.server.port))
        self.assertFalse(COMMON.port_in_use("127.0.0.1", 1))


# ---------------------------------------------------------------------------
# SFSS 部署总入口
# ---------------------------------------------------------------------------

STACK_BASE = {
    "COMPOSE_PROJECT_NAME": "sfss-test", "SFSS_RELEASE_ID": "REL-1", "SFSS_BOOTSTRAP_ADMINS": "ops-admin",
    "SFSS_ADMIN_SOURCE_CIDRS": "10.30.0.0/24", "SFSS_AUTH_BACKEND": "oidc",
    "LANDING_DOMAIN": "sfss.example.internal", "LANDING_PORT": "443",
    "LANDING_GREEN_CIDRS": "10.1.0.0/16", "LANDING_RED_CIDRS": "10.2.0.0/16",
    "LANDING_GREEN_URL": "https://green.example.internal:8443/green",
    "LANDING_RED_URL": "https://red.example.internal:8444/red",
    "LANDING_ADMIN_URL": "https://admin.example.internal:8445/admin",
}


def stack_fixture(root, **extra):
    root = Path(root)
    values = {**STACK_BASE, "HOST_STATE_DIR": str(root / "state"), "HOST_SECRETS_DIR": str(root / "secrets"),
              "HOST_TLS_DIR": str(root / "tls"), "STACK_DIR": str(root / "stack"),
              "SFSS_SSO_ISSUER_URL": "https://sso.example.internal/realms/sfss",
              "SFSS_SSO_REDIRECT_URIS": ",".join(f"https://{zone}.example.internal:{8442 + n}/v1/auth/sso/callback"
                                                 for n, zone in enumerate(("green", "red", "admin"), 1))}
    values.update(extra)
    return STACK.Stack(write_answers(root / "answers.env", values))


class StackTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def verify_with_probes(self, stack, probes):
        """在什么都没起的环境里跑 verify：容器、证书链、身份源发现按“正常”应答，门户与接口的应答由 probes 给出
        （(角色, 路径) → 状态码；没有列出的探测让测试失败）。返回 (打印出的 PASS / FAIL 行, 抛出的错误信息)。"""
        issuer = stack.values["SFSS_SSO_ISSUER_URL"]
        def get(_method_self, role, path):                    # 替换的是类上的方法：按绑定方法调用，多一个 self
            host = stack.hostnames[role] if stack.ports[role] == 443 else f"{stack.hostnames[role]}:{stack.ports[role]}"
            fixed = {("admin", "/ready"): (200, {}, json.dumps({"status": "ready"}).encode()),
                     ("admin", "/metrics"): (200, {}, b"sfss_runtime_accepted 1"),
                     ("landing", "/"): (403, {}, b""), ("landing", "/admin"): (302, {"location": "/"}, b"")}
            if (role, path) in fixed:
                status, headers, body = fixed[(role, path)]
            elif path == "/":
                status, headers, body = 200, {"strict-transport-security": "max-age=31536000"}, b""
            elif path == "/v1/auth/sso/login?probe=1":
                status, headers, body = 200, {}, b'{"sso": true}'
            elif path == "/v1/auth/sso/login":
                callback = urllib.parse.urlencode({"redirect_uri": f"https://{host}/v1/auth/sso/callback"})
                status, headers, body = 302, {"location": issuer + "/protocol/openid-connect/auth?" + callback}, b""
            elif path == f"/{role}":
                status, headers, body = 404, {}, b""
            elif (role, path) in probes:
                status, headers, body = probes[(role, path)], {}, b""
            else:
                raise AssertionError(f"verify probed {role} {path}, which the test did not expect")
            return status, headers, body, None
        running = {name: {"Service": name, "State": "running", "Status": "Up"} for name in stack.expected_services()}
        output = io.StringIO()
        with patch.object(STACK.Stack, "containers", return_value=running), \
             patch.object(STACK.COMMON, "https_request", return_value=(200, {}, b"", None)), \
             patch.object(STACK.COMMON, "days_left", return_value=400), \
             patch.object(STACK.Stack, "identity_discovery",
                          return_value=(200, {}, json.dumps({"issuer": issuer}).encode(), None)), \
             patch.object(STACK.Stack, "get", get), contextlib.redirect_stdout(output):
            error = ""
            try:
                stack.verify()
            except STACK.DeployError as exc:
                error = str(exc)
        return [line for line in output.getvalue().splitlines() if line.startswith(("PASS:", "FAIL:"))], error

    def test_verify_of_a_bidirectional_deployment_expects_both_directions_at_both_edges(self):
        """双向部署的 verify：两个数据区边缘都被转发上传会话接口和审批人的待办（未登录 401），管理接口在两个边缘都没有；
        各方向只在文件落地的那一侧有下载接口（绿区没有传入下载、红区没有外发下载）。任一项不成立就整体失败并点名。"""
        zeros = "00000000-0000-0000-0000-000000000000"
        probes = {("green", "/v1/admin/audit"): 404, ("red", "/v1/admin/audit"): 404,
                  ("green", f"/v1/uploads/{zeros}"): 401, ("red", f"/v1/uploads/{zeros}"): 401,
                  ("green", f"/v1/objects/{zeros}/download"): 404, ("red", f"/v1/outbound/{zeros}/download"): 404,
                  ("red", f"/v1/objects/{zeros}/download"): 401, ("green", f"/v1/outbound/{zeros}/download"): 401,
                  ("green", "/v1/approvals/pending"): 401, ("red", "/v1/approvals/pending"): 401}
        stack = stack_fixture(self.root, SFSS_DEPLOYMENT_MODE="bidirectional", SFSS_ACCEPT_UNIFIED_FAULT_DOMAIN="yes")
        lines, error = self.verify_with_probes(stack, probes)
        expected = len(stack.expected_services()) + 4 + 2 + 3 + 7 + 2 + 8         # 路由隔离在双向下是 8 项
        self.assertEqual((expected, [], ""), (len(lines), [line for line in lines if line.startswith("FAIL")], error))
        for message in ("upload session API is routed at the green edge (inbound uploads", "upload session API is routed at the red edge (outbound submissions",
                        "inbound download API is absent at the green edge", "outbound download API is absent at the red edge",
                        "each direction downloads where its files land", "approver to-do list is routed at both data edges",
                        "admin API is absent at the red edge"):
            self.assertTrue(any(message in line for line in lines), message)
        # 回归：红区网关上审批人的路径丢了（变回 404）——verify 必须抓住它
        lines, error = self.verify_with_probes(stack, {**probes, ("red", "/v1/approvals/pending"): 404})
        self.assertEqual(f"verify failed: 1 of {expected} checks did not pass", error)
        self.assertEqual(["FAIL: approver to-do list is routed at both data edges (who may handle approvals is the core's rule)"],
                         [line for line in lines if line.startswith("FAIL")])

    def test_verify_of_a_single_direction_deployment_still_expects_one_sided_routes(self):
        """单向部署的 verify 不变：上传接口只在提交的那一侧（入站绿区、出站红区），下载接口只在另一侧。"""
        zeros = "00000000-0000-0000-0000-000000000000"
        for mode, absent in (("inbound", (("red", "/v1/uploads"), ("green", f"/v1/objects/{zeros}/download"))),
                             ("outbound", (("green", "/v1/uploads"), ("red", f"/v1/objects/{zeros}/download")))):
            with self.subTest(mode=mode):
                (self.root / mode).mkdir()
                stack = stack_fixture(self.root / mode, SFSS_DEPLOYMENT_MODE=mode)
                lines, error = self.verify_with_probes(stack, {("green", "/v1/admin/audit"): 404, **{probe: 404 for probe in absent}})
                self.assertEqual((len(stack.expected_services()) + 4 + 2 + 3 + 7 + 2 + 3, ""),
                                 (len(lines), error))
                self.assertFalse(any(line.startswith("FAIL") for line in lines))

    def test_internal_pki_issues_a_usable_mtls_chain_and_installs_once(self):
        stack = stack_fixture(self.root)
        layout = stack.internal_pki()
        blue_ca = layout["green"]["blue-ca.pem"]
        gateway_ca = layout["blue"]["client-ca.pem"]
        self.assertIn(": OK", text("verify", "-CAfile", blue_ca, "-verify_hostname", "blue-in-sfss.internal",
                                   layout["blue"]["server.pem"]))
        for zone in ("green", "red", "admin"):
            client = layout[zone]["client.pem"]
            self.assertEqual("sfss-" + zone + "-gateway", text("x509", "-in", client, "-noout", "-subject", "-nameopt", "RFC2253").strip().split("CN=")[1].split(",")[0])
            self.assertIn("TLS Web Client Authentication", text("x509", "-in", client, "-noout", "-ext", "extendedKeyUsage"))
            self.assertIn(": OK", text("verify", "-CAfile", gateway_ca, client))
            verification = COMMON.openssl("crl", "-in", layout[zone]["blue-ca.crl.pem"], "-noout", "-CAfile", blue_ca)
            self.assertIn(b"verify OK", verification.stdout + verification.stderr)   # CRL 由对应的 CA 签发且签名有效
        next_update = text("crl", "-in", layout["blue"]["client-ca.crl.pem"], "-noout", "-nextupdate").split("=", 1)[1].strip()
        self.assertGreater((datetime.datetime.strptime(next_update, COMMON.CERTIFICATE_FORMAT).replace(tzinfo=datetime.timezone.utc)
                            - datetime.datetime.now(datetime.timezone.utc)).days, 3600)
        # 两个 CA 相互独立；CA 私钥只对属主可读写
        self.assertNotEqual(blue_ca.read_text(), gateway_ca.read_text())
        for name in ("blue-ca.key", "gateway-ca.key"):
            self.assertEqual(0o600, (stack.keystore / "internal" / name).stat().st_mode & 0o777)
        stack.ensure_workspace("keystore")
        stack.pki_init()
        for role, names in STACK.INTERNAL_FILES.items():
            for name in names:
                self.assertTrue((stack.tls_input / role / name).is_file(), f"{role}/{name}")
                self.assertEqual(0o600 if "key" in name else 0o644, (stack.tls_input / role / name).stat().st_mode & 0o777)
        with self.assertRaisesRegex(COMMON.DeployError, "already exists"):
            stack.pki_init()
        # 连续两次生成（同一秒内）互不干扰：暂存目录由系统分配唯一名称
        again = stack.internal_pki()
        self.assertNotEqual(layout["blue"]["server.pem"], again["blue"]["server.pem"])
        self.assertTrue(again["blue"]["server.pem"].is_file())

    def test_answers_must_describe_a_consistent_landing_and_private_workspace(self):
        stack_fixture(self.root)                                        # 基线可通过
        for extra, message in (
                ({"STACK_DIR": str(self.root / "state" / "stack")}, "separate tree"),
                ({"STACK_DIR": "relative/stack"}, "absolute canonical"),
                ({"LANDING_GREEN_URL": "https://other.example.internal:8443/green"}, "is not the host of any SFSS_SSO_REDIRECT_URIS entry"),
                ({"GREEN_HOSTNAME": "other.example.internal"}, "GREEN_HOSTNAME must match the host of LANDING_GREEN_URL"),
                ({"LANDING_PORT": "8443"}, "distinct"),
                ({"SFSS_SSO_ISSUER_URL": "http://sso.example.internal/realms/sfss"}, "SFSS_SSO_ISSUER_URL"),
                ({"SFSS_SSO_ISSUER_URL": "https://green.example.internal/realms/sfss"}, "identity provider hostname must differ")):
            with self.subTest(extra=extra), self.assertRaisesRegex((COMMON.DeployError, ValueError), message):
                stack_fixture(self.root, **extra)
        # 回调地址与客户端密钥文件在对接设置里校验（不依赖 Docker）
        stack = stack_fixture(self.root, SFSS_SSO_CLIENT_SECRET_SOURCE=str(self.root / "sso-client-secret"))
        registered = stack.values["SFSS_SSO_REDIRECT_URIS"]
        for redirect, message in (("https://*.example.internal/v1/auth/sso/callback", "exact HTTPS"),
                                  ("http://green.example.internal:8443/v1/auth/sso/callback", "exact HTTPS"),
                                  ("https://green.example.internal:8443/other", "exact HTTPS")):
            with self.subTest(redirect=redirect), self.assertRaisesRegex(ValueError, message):
                stack.deployment.values["SFSS_SSO_REDIRECT_URIS"] = redirect
                stack.deployment.sso_settings()
        stack.deployment.values["SFSS_SSO_REDIRECT_URIS"] = registered
        with self.assertRaisesRegex(ValueError, "absolute path"):
            stack.deployment.values["SFSS_SSO_CLIENT_SECRET_SOURCE"] = "relative/secret"
            stack.deployment.sso_settings()
        with self.assertRaisesRegex(COMMON.DeployError, "requires the landing entry"):
            stack_fixture(self.root, **{"LANDING_DOMAIN": ""})

    def test_deploy_runs_the_reviewed_sequence_and_leaves_the_secrets_directory_to_prepare(self):
        stack = stack_fixture(self.root, S3_IMAGE_SOURCE="minio/minio:RELEASE.2025-04-22T22-12-26Z",
                             SFSS_STORAGE_BACKEND="s3", SFSS_S3_ENDPOINT_URL="http://minio:9000",
                             SFSS_S3_ALLOW_INSECURE_ENDPOINT="true")
        for role, names in stack.deployment.tls_files().items():
            for name in names:
                (stack.tls_input / role).mkdir(parents=True, exist_ok=True)
                (stack.tls_input / role / name).write_text(role + "/" + name + "\n")
        calls = []
        with patch.object(STACK.Stack, "manage", side_effect=lambda command, *args, **kw: calls.append((command, args)) or {}), \
             patch.object(STACK.Stack, "wait_healthy"), patch.object(STACK.Stack, "verify") as verify:
            stack.deploy(offline_images=True)
        self.assertEqual(["lock-images", "lock-s3", "prepare", "build", "initialize", "up"], [command for command, _ in calls])
        self.assertEqual([("--offline-images",), ("--offline-images",), (), (), (), ()], [args for _, args in calls])
        verify.assert_called_once()
        calls.clear()
        with patch.object(STACK.Stack, "manage", side_effect=lambda command, *args, **kw: calls.append((command, args))), \
             patch.object(STACK.Stack, "wait_healthy"), patch.object(STACK.Stack, "verify"):
            stack.deploy(image_lock="/release/lock.json", expected_sha256="a" * 64)
        self.assertEqual(["import-image-lock", "prepare", "initialize", "up"], [command for command, _ in calls])
        # 秘密目录只能由 prepare 创建并交给服务账号：部署前后总入口都不得预先创建它
        self.assertFalse(stack.secrets.exists())
        with self.assertRaisesRegex(COMMON.DeployError, "already holds a database"):
            (stack.state / "data").mkdir(parents=True)
            (stack.state / "data" / "sfss.db").write_text("")
            stack.deploy()

    def test_documented_two_word_cli_commands(self):
        with patch.object(STACK, "Stack") as factory:
            self.assertEqual(0, STACK.main(["--env", "answers", "certs", "request"]))
            factory.return_value.certs_request.assert_called_once_with(False)
            self.assertEqual(0, STACK.main(["--env", "answers", "pki", "init"]))
            factory.return_value.pki_init.assert_called_once()

    def test_admin_password_reseals_the_configuration_before_starting(self):
        """init-admin 写入 system_config（admin_initialized），会改变配置指纹；不重新封存，预检会拒绝启动。"""
        stack = stack_fixture(self.root)
        command = ["docker", "compose", "run", "--rm", "--no-deps", "--entrypoint", "sfss-admin", "core",
                   "init-admin", "--data-dir", "/srv/sfss-inbound"]
        with patch.object(STACK.Stack, "stop"), patch.object(STACK.Stack, "wait_healthy"), \
             patch.object(STACK.Stack, "compose_command", return_value=command), \
             patch.object(STACK.subprocess, "run", return_value=subprocess.CompletedProcess(command, 0)) as init, \
             patch.object(STACK.Stack, "manage") as manage:
            stack.admin_password()
            self.assertEqual(["fingerprint", "up"], [call.args[0] for call in manage.call_args_list])
            manage.reset_mock()
            init.return_value = subprocess.CompletedProcess(command, 1)       # 口令太短或输入被取消
            with self.assertRaisesRegex(COMMON.DeployError, "init-admin did not complete"):
                stack.admin_password()
            manage.assert_not_called()

    def test_smtp_password_is_typed_twice_and_reaches_manage_only_through_stdin(self):
        """审批邮件的 SMTP 口令：交互式输入两遍，只经标准输入交给 manage.sh；不进命令行参数，
        不停服、不重启、不重新封存（这个文件不计入配置封存）。"""
        stack = stack_fixture(self.root)
        calls = []
        with patch.object(STACK.getpass, "getpass", side_effect=["mail-secret", "mail-secret"]), \
             patch.object(STACK.Stack, "manage", side_effect=lambda command, *args, **kw: calls.append((command, kw)) or {"stored": True}):
            stack.smtp_password()
        self.assertEqual([("smtp-password", {"output": True, "data": b"mail-secret\n"})], calls)
        for entries in (["mail-secret", "different"], ["", ""]):                       # 两次不一致或为空：不调用 manage
            with patch.object(STACK.getpass, "getpass", side_effect=entries), patch.object(STACK.Stack, "manage") as manage:
                with self.assertRaisesRegex(COMMON.DeployError, "must match"):
                    stack.smtp_password()
                manage.assert_not_called()
        with patch.object(STACK.getpass, "getpass", side_effect=["mail-secret", "mail-secret"]), \
             patch.object(STACK.Stack, "manage", return_value={"status": "error"}):      # 没得到写入确认：如实报错
            with self.assertRaisesRegex(COMMON.DeployError, "did not confirm"):
                stack.smtp_password()
        with patch.object(STACK.getpass, "getpass", side_effect=["口令", "口令"]):       # 非 ASCII：manage.sh 不接受，不发出请求
            with patch.object(STACK.Stack, "manage") as manage:
                with self.assertRaises(ValueError):
                    stack.smtp_password()
                manage.assert_not_called()
        with patch.object(STACK, "Stack") as factory:
            self.assertEqual(0, STACK.main(["--env", "answers", "smtp-password"]))
            factory.return_value.smtp_password.assert_called_once_with()
        self.assertIn("smtp-password", STACK.COMMANDS)
        self.assertIn("smtp-password", (ROOT / "deploy/docker-production-inbound/stack.sh").read_text(encoding="utf-8"))

    def test_revoke_local_password_stops_runs_the_command_and_restarts_without_resealing(self):
        """口令表不计入配置指纹：撤销本地口令后直接启动，不需要 fingerprint。"""
        stack = stack_fixture(self.root)
        calls = []
        with patch.object(STACK.Stack, "stop"), patch.object(STACK.Stack, "wait_healthy"), \
             patch.object(STACK.Stack, "manage", side_effect=lambda command, *args, **kw: calls.append((command, args)) or {}):
            stack.revoke_local_password("wangwei1")
            with self.assertRaisesRegex(COMMON.DeployError, "single account name"):
                stack.revoke_local_password("wang wei")
        self.assertEqual([("revoke-local-password", ("--username", "wangwei1")), ("up", ())], calls)

    def test_access_policy_is_shown_from_the_database_and_changed_only_by_root_with_a_reseal(self):
        """网络访问白名单只能在主机上以 root 修改：停服 → 写入数据库并重新渲染 → 重新封存指纹 → 启动。"""
        stack = stack_fixture(self.root)
        current = {"recorded": True, "management_source_cidrs": ["10.20.10.0/24"], "updated_at": 0, "updated_by": "system",
                   "landing_green_cidrs": ["10.10.0.0/16"], "landing_red_cidrs": ["10.20.0.0/16"]}
        calls = []
        def manage(command, *args, **kwargs):
            calls.append((command, args))
            return current if command == "show-access-policy" else {"status": "updated"}
        with patch.object(STACK.os, "geteuid", return_value=1000):
            with self.assertRaisesRegex(COMMON.DeployError, "run as root"):
                stack.set_access_policy("10.20.10.0/24,10.13.13.156/32", None, None, True)
        self.assertEqual([], calls)
        with patch.object(STACK.os, "geteuid", return_value=0), patch.object(STACK.Stack, "stop"), \
             patch.object(STACK.Stack, "wait_healthy"), patch.object(STACK.Stack, "manage", side_effect=manage):
            stack.set_access_policy("10.20.10.0/24,10.13.13.156/32", None, None, True)
            self.assertEqual([("show-access-policy", ()),
                              ("set-access-policy", ("--management-cidrs", "10.20.10.0/24,10.13.13.156/32")),
                              ("fingerprint", ()), ("up", ())], calls)
            calls.clear()
            stack.set_access_policy("10.20.10.0/24", None, None, True)          # 没有变化：不重启
            self.assertEqual([("show-access-policy", ())], calls)
            calls.clear()
            with self.assertRaisesRegex(COMMON.DeployError, "refusing to change"):   # 非交互且没有 --yes
                stack.set_access_policy("10.9.0.0/16", None, None, False)
            with self.assertRaisesRegex(COMMON.DeployError, "nothing to change"):
                stack.set_access_policy(None, None, None, True)
            with self.assertRaisesRegex(COMMON.DeployError, "must not overlap: 10.20.0.0/16"):
                stack.set_access_policy(None, "10.20.0.0/16", None, True)       # 改绿区时压到了现有的红区名单
            self.assertEqual([("show-access-policy", ())] * 2, calls)          # 被拒绝的修改既不写入也不重启
            calls.clear()
            stack.set_access_policy(None, None, "10.30.0.0/16", True)           # 只改红区：绿区名单原样保留，不用再抄一遍
            self.assertEqual([("show-access-policy", ()), ("set-access-policy", ("--landing-red-cidrs", "10.30.0.0/16")),
                              ("fingerprint", ()), ("up", ())], calls)
            calls.clear()
            # 增量修改：只写出要加、要减的网段，其余保持不变；几个名单可以写在同一条命令里，只重启一次
            stack.set_access_policy(None, None, None, True, add={"management": "10.13.13.156/32", "landing_red": "10.31.0.0/16"})
            self.assertEqual([("show-access-policy", ()),
                              ("set-access-policy", ("--management-cidrs", "10.20.10.0/24,10.13.13.156/32",
                                                     "--landing-red-cidrs", "10.20.0.0/16,10.31.0.0/16")),
                              ("fingerprint", ()), ("up", ())], calls)
            calls.clear()
            stack.set_access_policy(None, None, None, True, remove={"landing_green": "10.10.0.0/16"})
            self.assertEqual([("show-access-policy", ()), ("set-access-policy", ("--landing-green-cidrs", "")),
                              ("fingerprint", ()), ("up", ())], calls)
            calls.clear()
            # 以下都在停服之前被拒绝（或确认没有变化）：既不写入也不重启
            for args, kind, payload, message in (
                    ((None, None, None, True), "remove", {"landing_green": "10.99.0.0/16"}, "is not in the list"),
                    ((None, None, None, True), "add", {"management": "10.11.13.5/40"}, "invalid network"),
                    ((None, None, None, True), "add", {"landing_red": "10.10.0.0/16"}, "must not overlap"),
                    ((None, None, None, True), "remove", {"management": "10.20.10.0/24"}, "at least one network"),
                    (("10.0.0.0/8", None, None, True), "add", {"management": "10.9.0.0/16"}, "replaces the whole list"),
                    ((None, None, None, True), "add", {"management": "10.20.10.0/24"}, None)):      # 已经有了：没有变化
                with self.subTest(kind=kind, payload=payload):
                    if message:
                        with self.assertRaisesRegex(COMMON.DeployError, message):
                            stack.set_access_policy(*args, **{kind: payload})
                    else:
                        self.assertIsNone(stack.set_access_policy(*args, **{kind: payload}))
                    self.assertEqual([("show-access-policy", ())], calls)
                    calls.clear()
            stack.access_policy()
        self.assertEqual([("show-access-policy", ())], calls)

    def test_set_access_policy_help_is_readable_on_the_server(self):
        """帮助是运维在服务器上的终端里看的（2026-12-21 重写）：一行用法、示例紧跟说明、选项按五个名单分组且各占一行，
        80 列的终端里没有一行出界；示例里出现的每个选项都真实存在。此前是 16 个英文长选项：用法占十几行、没有示例。"""
        def display_width(line):
            import unicodedata
            return sum(2 if unicodedata.east_asian_width(character) in "WF" else 1 for character in line)
        output = io.StringIO()
        with patch.dict(os.environ, {"COLUMNS": "80"}), contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as stopped:
                STACK.main(["--env", "answers", "set-access-policy", "--help"])
        self.assertEqual(0, stopped.exception.code)
        help_text = output.getvalue()
        lines = help_text.splitlines()
        self.assertEqual(lines[0], "usage: stack.sh set-access-policy [--yes] [名单选项 …]")
        self.assertEqual([], [line for line in lines if display_width(line) > 80], "every line fits an 80-column terminal")
        self.assertNotIn("comma-separated", help_text)
        self.assertLess(help_text.index("示例"), help_text.index("通用选项"), "the examples come before the list of options")
        for _name, (option, _field, label) in STACK.ACCESS_LISTS.items():
            group = help_text[help_text.index(label + ":"):]
            group = group[:group.index("\n\n")] if "\n\n" in group else group
            self.assertTrue(re.search(rf"^  --add-{option} 网段\s+加网段", group, re.M), label)
            self.assertTrue(re.search(rf"^  --remove-{option} 网段\s+减网段", group, re.M), label)
            self.assertTrue(re.search(rf"^  --{option} 网段\s+整体替换", group, re.M), label)   # 各占一行，和加 / 减在同一组里
        self.assertTrue(re.search(r"^  --yes\s+免确认", help_text, re.M))
        examples = help_text[help_text.index("示例"):help_text.index("通用选项")]
        for command in ("$S access-policy",
                        "$S set-access-policy --add-management-cidrs 10.13.13.156/32",
                        "$S set-access-policy --remove-landing-red-cidrs 10.11.15.0/24 \\\n"
                        "                       --add-landing-red-cidrs 10.13.15.0/24",
                        "$S set-access-policy --add-landing-green-cidrs 10.11.16.0/24 \\\n"
                        "                       --add-green-portal-cidrs 10.11.16.0/24",
                        '$S set-access-policy --green-portal-cidrs ""',
                        "$S set-access-policy --yes --add-management-cidrs 10.13.13.156/32"):
            self.assertIn(command, examples)
        offered = set(re.findall(r"^  (--[a-z-]+)", help_text[help_text.index("通用选项"):], flags=re.M))
        expected = {"--yes"} | {flag for _n, (option, _f, _l) in STACK.ACCESS_LISTS.items()
                                for flag in (f"--add-{option}", f"--remove-{option}", f"--{option}")}
        self.assertEqual(expected, offered)            # 16 个选项：一个不少，一个不多
        used = set(re.findall(r"(--[a-z][a-z-]*)", examples))
        self.assertEqual(set(), used - offered - {"--env"}, "an example must not show an option that does not exist")   # --env 是 stack.sh 自己的
        # 主命令列表里的说明只有一行（过长的会折行，折在哪取决于前面的命令名有多长），并指向这个命令自己的帮助
        overview = io.StringIO()
        with patch.dict(os.environ, {"COLUMNS": "80"}), contextlib.redirect_stdout(overview):
            with self.assertRaises(SystemExit):
                STACK.main(["--env", "answers", "--help"])
        self.assertIn("写法和示例见 set-access-policy --help", " ".join(overview.getvalue().split()))

    def test_giving_no_list_option_says_where_to_look(self):
        stack = stack_fixture(self.root)
        with patch.object(STACK.os, "geteuid", return_value=0):
            with self.assertRaisesRegex(COMMON.DeployError, "nothing to change.*set-access-policy --help"):
                stack.set_access_policy(None, None, None, True)                     # 校验在停服之前：什么都没碰

    def test_a_failed_manage_command_shows_its_cause_not_the_compose_progress_lines(self):
        """manage.sh 把原因写成标准输出的最后一行 JSON；compose 的进度行在标准错误上、恰好排在最后。此前取两个流
        拼在一起的最后六行，屏幕上只剩“Container … Creating”（2026-12-21 生产上一次升级失败就这样把原因丢了）。"""
        def failure(stdout, stderr):
            stack = stack_fixture(self.root)
            reply = SimpleNamespace(returncode=1, stdout=stdout.encode(), stderr=stderr.encode())
            with patch.object(STACK, "sh", return_value=reply):
                with self.assertRaises(COMMON.DeployError) as stopped:
                    stack.manage("upgrade-release", "--image-lock", "x")
            return str(stopped.exception)
        progress = "".join(f" Container sfss-x-core-run-{n:012x} {state} \n" for n in range(4) for state in ("Creating", "Created"))
        cause = ("release upgrade failed and was rolled back (the previous release is installed again); cause: "
                 "compose.env differs from the reviewed answers and immutable image lock")
        message = failure(json.dumps({"status": "error", "operation": "upgrade-release", "detail": cause}) + "\n", progress)
        self.assertIn("manage.sh upgrade-release failed:\n    " + cause, message)      # 原因在最前
        self.assertNotIn("Creating", message)
        # 一次性容器自己写在标准错误上的报错跟在原因之后
        message = failure(json.dumps({"status": "error", "detail": cause}) + "\n",
                          progress + "sfss-admin: OperationError: SFSS data directory is in use\n")
        self.assertTrue(message.endswith(cause + "\n    sfss-admin: OperationError: SFSS data directory is in use"), message)
        # 没有 JSON 时给出最后的非进度行；只有进度行时原样给出（容器停在哪一步也是线索）
        message = failure("", progress + "Traceback (most recent call last):\nValueError: boom\n")
        self.assertTrue(message.endswith("ValueError: boom") and "Creating" not in message, message)
        message = failure("", progress)
        self.assertEqual(6, len(message.splitlines()) - 1, message)
        self.assertIn("core-run-000000000003 Created", message)

    def test_access_policy_cli_options(self):
        with patch.object(STACK, "Stack") as factory:
            self.assertEqual(0, STACK.main(["--env", "answers", "access-policy"]))
            factory.return_value.access_policy.assert_called_once_with()
            self.assertEqual(0, STACK.main(["--env", "answers", "set-access-policy", "--management-cidrs", "10.0.0.0/8", "--yes"]))
            factory.return_value.set_access_policy.assert_called_once_with("10.0.0.0/8", None, None, True)
            self.assertEqual(0, STACK.main(["--env", "answers", "set-access-policy", "--landing-green-cidrs", "10.1.0.0/16",
                                            "--landing-red-cidrs", "10.2.0.0/16"]))
            factory.return_value.set_access_policy.assert_called_with(None, "10.1.0.0/16", "10.2.0.0/16", False)
            self.assertEqual(0, STACK.main(["--env", "answers", "set-access-policy", "--add-management-cidrs", "10.9.0.0/16",
                                            "--remove-landing-red-cidrs", "10.2.0.0/16", "--yes"]))
            factory.return_value.set_access_policy.assert_called_with(
                None, None, None, True,
                add={"management": "10.9.0.0/16", "landing_green": None, "landing_red": None, "green_portal": None, "red_portal": None},
                remove={"management": None, "landing_green": None, "landing_red": "10.2.0.0/16", "green_portal": None, "red_portal": None})
            # 门户自己的访问来源：可以单独给，空字符串表示取消限制
            self.assertEqual(0, STACK.main(["--env", "answers", "set-access-policy", "--red-portal-cidrs", "10.30.0.0/16", "--yes"]))
            factory.return_value.set_access_policy.assert_called_with(None, None, None, True, red_portal="10.30.0.0/16")
            self.assertEqual(0, STACK.main(["--env", "answers", "set-access-policy", "--add-green-portal-cidrs", "10.10.0.0/16",
                                            "--add-red-portal-cidrs", "", "--yes"]))
            factory.return_value.set_access_policy.assert_called_with(
                None, None, None, True, add={"management": None, "landing_green": None, "landing_red": None,
                                             "green_portal": "10.10.0.0/16", "red_portal": ""})

    def test_access_short_form_help_is_readable_on_the_server(self):
        """access 是 2026-12-24 应运维要求加的短写法：set-access-policy 把动词和名单名粘在一个长选项里，一行看不全，
        认不出哪个是操作、哪个是名单、哪个是网段。帮助里 80 列的终端没有一行出界；名单这一段与实现一致（ACCESS_NAMES
        覆盖 ACCESS_LISTS 的每个名单，也没有多余的名字）；示例里的操作和名单都真实存在。"""
        output = io.StringIO()
        with patch.dict(os.environ, {"COLUMNS": "80"}), contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as stopped:
                STACK.main(["--env", "answers", "access", "--help"])
        self.assertEqual(0, stopped.exception.code)
        help_text = output.getvalue()
        lines = help_text.splitlines()

        def display_width(line):
            import unicodedata
            return sum(2 if unicodedata.east_asian_width(character) in "WF" else 1 for character in line)

        self.assertEqual([], [line for line in lines if display_width(line) > 80], "every line fits an 80-column terminal")
        self.assertEqual(["usage: stack.sh access show [名单 …]",
                          "      stack.sh access 操作 名单 网段 [网段 …] [操作 名单 网段 …] [--yes]"], lines[:2])
        # 名单这一段：短名齐全、没有多余的；短名到 ACCESS_LISTS 的映射覆盖每个名单（新增名单时必须同时起短名）
        self.assertEqual(set(STACK.ACCESS_LISTS), set(STACK.ACCESS_NAMES.values()))
        table = help_text[help_text.index("名单："):help_text.index("网段写成")]
        self.assertEqual(list(STACK.ACCESS_NAMES), re.findall(r"(?:^名单： |^\s+)([a-z-]+) ", table, flags=re.M))
        for verb in STACK.ACCESS_VERBS:
            self.assertIn(verb, help_text[help_text.index("操作："):help_text.index("名单：")])
        # 示例里的每个名单、每个操作都真实存在
        examples = help_text[help_text.index("示例"):help_text.index("参数:")]
        words = set(re.findall(r"[a-z][a-z-]*", examples))
        self.assertEqual(set(), {name for name in words if "-" in name and name not in STACK.ACCESS_NAMES} - {"--env", "--yes"})
        self.assertIn("$S access show", examples)
        for example in ("$S access add admin 10.13.13.156",
                        "$S access remove landing-red 10.11.15.0/24",
                        "$S access set portal-red 10.13.24.0/24 10.11.24.0/24 10.20.24.0/24",
                        '$S access set portal-green ""',
                        "$S access add landing-green+portal-green 10.11.16.0/24",
                        "$S access remove landing-red 10.11.15.0/24 \\\n          add landing-red 10.13.15.0/24",
                        "$S access add admin 10.13.13.156 --yes"):
            self.assertIn(example, examples)
        self.assertRegex(examples, re.compile(r"^\s+\$S access (add|remove|set) [a-z-]+ .+$", re.M))
        overview = io.StringIO()
        with patch.dict(os.environ, {"COLUMNS": "80"}), contextlib.redirect_stdout(overview):
            with self.assertRaises(SystemExit):
                STACK.main(["--env", "answers", "--help"])
        self.assertRegex(overview.getvalue(), r"\n\s+access\s")

    def test_access_short_form_folds_onto_the_long_options_and_the_same_steps(self):
        """access add / remove / set 折算成整份名单交给 set-access-policy，之后是同样的停服、写入、重新封存、启动；
        命令行上的错误都在停服之前报出来。"""
        def parse(*words):
            return STACK.parse_access(list(words))

        self.assertEqual([("show", [], [])], parse("show"))
        self.assertEqual([("show", ["management", "red_portal"], [])], parse("show", "admin", "portal-red"))
        self.assertEqual([("add", ["management"], ["10.13.13.156"])], parse("add", "admin", "10.13.13.156"))
        self.assertEqual([("set", ["red_portal"], ["10.13.24.0/24", "10.11.24.0/24", "10.20.24.0/24"])],
                         parse("set", "portal-red", "10.13.24.0/24", "10.11.24.0/24,10.20.24.0/24"))     # 空格或逗号隔开都行
        self.assertEqual([("set", ["green_portal"], [])], parse("set", "portal-green", ""))              # 空名单 = 不限制
        # 名单用 + 连起来：同一些网段加到每个名单，顺序与 ACCESS_LISTS 一致
        self.assertEqual([("add", ["landing_green", "green_portal"], ["10.11.16.0/24"])],
                         parse("add", "portal-green+landing-green", "10.11.16.0/24"))
        # 几段修改写在同一条命令里
        self.assertEqual([("remove", ["landing_red"], ["10.20.0.0/16"]), ("add", ["management", "landing_red"], ["10.31.0.0/16"])],
                         parse("remove", "landing-red", "10.20.0.0/16", "add", "landing-red+admin", "10.31.0.0/16"))
        for words, message in (((), "先写操作"),
                               (("list", "admin"), "先写操作"),
                               (("show", "admin", "add", "admin", "10.0.0.0/8"), "show 只用来看"),
                               (("admin", "10.0.0.0/8"), "先写操作"),
                               (("add", "admin"), "add admin 后面要写网段"),
                               (("add", "admin", "add", "landing-red", "10.0.0.0/8"), "add admin 后面要写网段"),
                               (("add", "admin", "add"), "add admin 后面要写网段"),
                               (("remove", "landing-red", "10.0.0.0/8", "add"), "add 后面要写名单"),
                               (("add", "mgmt", "10.0.0.0/8"), "没有这样的名单：'mgmt'"),
                               (("add", "landing-red+", "10.0.0.0/8"), "没有这样的名单"),
                               (("add", "admin", ""), "只有 set 可以把名单替换成空"),
                               (("set", "portal-green", '', "10.0.0.0/8"), "只有 set 可以把名单替换成空")):
            with self.subTest(words=words):
                with self.assertRaisesRegex(COMMON.DeployError, message):
                    parse(*words)
        # 命令行入口：位置参数和 --yes 接上
        with patch.object(STACK, "Stack") as factory:
            self.assertEqual(0, STACK.main(["--env", "answers", "access", "show"]))
            factory.return_value.access_policy.assert_called_once_with(None)
            self.assertEqual(0, STACK.main(["--env", "answers", "access", "show", "admin", "portal-red"]))
            factory.return_value.access_policy.assert_called_with(["management", "red_portal"])
            self.assertEqual(0, STACK.main(["--env", "answers", "access", "--yes", "add", "admin", "10.13.13.156"]))
            factory.return_value.access.assert_called_once_with([("add", ["management"], ["10.13.13.156"])], True)
            self.assertEqual(0, STACK.main(["--env", "answers", "access", "remove", "landing-red", "10.20.0.0/16",
                                            "add", "landing-red", "10.31.0.0/16"]))
            factory.return_value.access.assert_called_with(
                [("remove", ["landing_red"], ["10.20.0.0/16"]), ("add", ["landing_red"], ["10.31.0.0/16"])], False)
            factory.return_value.access_policy.reset_mock()
            factory.return_value.access.reset_mock()
            errors = io.StringIO()
            with contextlib.redirect_stderr(errors):             # 用法错误：原因打印出来、返回 1，什么都没执行
                self.assertEqual(1, STACK.main(["--env", "answers", "access"]))
                self.assertEqual(1, STACK.main(["--env", "answers", "access", "add", "no-such-list", "10.0.0.0/8"]))
                self.assertEqual(1, STACK.main(["--env", "answers", "access", "show", "admin", "add", "admin", "10.0.0.0/8"]))
            self.assertIn("ERROR: access 后面先写操作", errors.getvalue())
            self.assertIn("没有这样的名单：'no-such-list'。可用的名单：admin, landing-green, landing-red, portal-green, portal-red", errors.getvalue())
            self.assertIn("show 只用来看", errors.getvalue())
            factory.return_value.access_policy.assert_not_called()
            factory.return_value.access.assert_not_called()
        # 行为：折算成整份名单之后，与长选项写法走同一条路（停服 → 写入 → 重新封存 → 启动）
        stack = stack_fixture(self.root)
        current = {"recorded": True, "management_source_cidrs": ["10.20.10.0/24"], "updated_at": 0, "updated_by": "system",
                   "landing_green_cidrs": ["10.10.0.0/16"], "landing_red_cidrs": ["10.20.0.0/16"]}
        calls = []

        def manage(command, *args, **kwargs):
            calls.append((command, args))
            return current if command == "show-access-policy" else {"status": "updated"}

        with patch.object(STACK.os, "geteuid", return_value=1000):
            with self.assertRaisesRegex(COMMON.DeployError, "run as root"):
                stack.access(parse("add", "admin", "10.13.13.156"), True)
        self.assertEqual([], calls)
        shown = io.StringIO()
        with patch.object(STACK.os, "geteuid", return_value=0), patch.object(STACK.Stack, "stop"), \
             patch.object(STACK.Stack, "wait_healthy"), patch.object(STACK.Stack, "manage", side_effect=manage), \
             contextlib.redirect_stdout(shown):
            stack.access(parse("add", "landing-green+portal-green", "10.11.16.0/24", "remove", "landing-red", "10.20.0.0/16",
                               "add", "landing-red", "10.31.0.0/16"), True)
            # 没动的名单（管理台）不传；动了的一律给出整份名单
            self.assertEqual([("show-access-policy", ()),
                              ("set-access-policy", ("--landing-green-cidrs", "10.10.0.0/16,10.11.16.0/24",
                                                     "--landing-red-cidrs", "10.31.0.0/16",
                                                     "--green-portal-cidrs", "10.11.16.0/24")),
                              ("fingerprint", ()), ("up", ())], calls)
            calls.clear()
            current["green_portal_cidrs"] = ["10.10.0.0/16"]
            stack.access(parse("set", "portal-green", ""), True)                 # 取消绿区门户的来源限制
            self.assertEqual([("show-access-policy", ()), ("set-access-policy", ("--green-portal-cidrs", "")),
                              ("fingerprint", ()), ("up", ())], calls)
            del current["green_portal_cidrs"]
            calls.clear()
            # 以下都在停服之前被拒绝：既不写入也不重启
            for words, message in ((("set", "admin", "10.9.0.0/16", "add", "admin", "10.8.0.0/16"), "既整体替换"),
                                   (("add", "admin", "10.11.13.5/40"), "invalid network"),
                                   (("remove", "landing-red", "10.99.0.0/16"), "is not in the list"),
                                   (("set", "admin", ""), "at least one network"),
                                   (("set", "landing-red", "10.10.0.0/16"), "must not overlap"),
                                   (("add", "admin", "10.20.10.0/24"), "没有变化")):            # 已经有了：不重启
                with self.subTest(words=words):
                    if message == "没有变化":
                        self.assertIsNone(stack.access(parse(*words), True))
                    else:
                        with self.assertRaisesRegex(COMMON.DeployError, message):
                            stack.access(parse(*words), True)
                    # 同一个名单既替换又加减：还没去读当前的名单就被拒绝，所以连查看都没有
                    self.assertEqual([] if message == "既整体替换" else [("show-access-policy", ())], calls)
                    calls.clear()
            stack.access_policy()
            stack.access_policy(only=["red_portal"])
        self.assertEqual([("show-access-policy", ()), ("show-access-policy", ())], calls)

    def test_access_output_folds_long_lists_and_shows_what_is_added_and_removed(self):
        """名单有七八个网段时，一行在 80 列的终端里被硬折成三行。现在名单名单独一行、网段统一缩进，按显示宽度折在
        逗号之后、续行对齐（宽度扣掉 log 的 [deploy] 前缀）；修改前的对比把“现在”“加上”“减去”各列一行，没有的不印，
        不用拿前后两串网段自己比。2026-12-24 第一次实现时，这条测试抓到过折行之后每个网段各占一行的缺陷。"""
        wide = [f"10.12.{n}.0/24" for n in range(14, 22)]
        self.assertEqual(["      现在：10.12.14.0/24, 10.12.15.0/24, 10.12.16.0/24",
                          "            10.12.17.0/24, 10.12.18.0/24, 10.12.19.0/24",
                          "            10.12.20.0/24, 10.12.21.0/24"], STACK.fold_list("      现在：", wide))
        self.assertEqual(["      "], STACK.fold_list("      ", []))
        for line in STACK.fold_list("      现在：", wide) + STACK.fold_list("  统一入口首页导向绿区门户：", wide):
            self.assertLessEqual(STACK.display_width(STACK.LOG_PREFIX + line), STACK.TERMINAL_WIDTH, line)
        # 一句说明只在标点之后折，续行保留缩进，折完都在宽度以内；拼回去还是原句
        sentence = "  门户名单由区域网关执行；服务器自己的地址始终放行，供健康检查、部署验证和本机的 status 使用"
        folded = STACK.fold_text(sentence)
        self.assertEqual(sentence.replace(" ", ""), "".join(part.strip() for part in folded).replace(" ", ""))
        self.assertTrue(all(part.startswith("  ") for part in folded), folded)
        self.assertGreater(len(folded), 1)
        for line in folded:
            self.assertLessEqual(STACK.display_width(STACK.LOG_PREFIX + line), STACK.TERMINAL_WIDTH, line)
        self.assertEqual(["一行放得下的话不折"], STACK.fold_text("一行放得下的话不折"))
        self.assertEqual("绿区门户允许访问的来源", STACK.plain_label("绿区门户允许访问的来源（空 = 不限制）"))
        self.assertEqual("管理台，以及统一入口的 /admin", STACK.plain_label("管理台，以及统一入口的 /admin"))
        stack = stack_fixture(self.root)
        current = {"recorded": True, "management_source_cidrs": ["10.20.10.0/24"], "updated_at": 0, "updated_by": "system",
                   "landing_green_cidrs": wide, "landing_red_cidrs": ["10.20.0.0/16"], "green_portal_cidrs": []}

        def manage(command, *args, **kwargs):
            return current if command == "show-access-policy" else {"status": "updated"}

        shown = io.StringIO()
        with patch.object(STACK.os, "geteuid", return_value=0), patch.object(STACK.Stack, "stop"), \
             patch.object(STACK.Stack, "wait_healthy"), patch.object(STACK.Stack, "manage", side_effect=manage), \
             contextlib.redirect_stdout(shown):
            stack.access(STACK.parse_access(["remove", "landing-green", "10.12.15.0/24", "add", "landing-green", "10.12.99.0/24",
                                             "add", "portal-green", "10.12.14.0/24"]), True)
            stack.access_policy()
        lines = shown.getvalue().splitlines()
        self.assertEqual([], [line for line in lines if STACK.display_width(line) > STACK.TERMINAL_WIDTH],
                         "no line is wider than 78 columns, the [deploy] prefix included")
        text = "\n".join(lines)
        for expected in ("* 统一入口首页导向绿区门户", "现在：10.12.14.0/24", "加上：10.12.99.0/24", "减去：10.12.15.0/24",
                         "* 绿区门户允许访问的来源", "现在：不限制", "加上：10.12.14.0/24",
                         "  绿区门户允许访问的来源\n"):                                     # 两个门户名单都是空的：不印“门户名单由区域网关执行”
            self.assertIn(expected, text)
        self.assertNotIn("改为", text)                                 # “改为”是“现在 + 加上 − 减去”的重复，不再印
        red = text[text.index("统一入口首页导向红区门户"):text.index("绿区门户允许访问的来源")]
        self.assertNotIn("加上", red)                                   # 没改的名单不列出加减
        self.assertNotIn("空 = 不限制", text)                           # 显示名单时标签不带这句括号说明
        shown = io.StringIO()
        with patch.object(STACK.Stack, "manage", side_effect=manage), contextlib.redirect_stdout(shown):
            stack.access_policy(only=["red_portal"])
        self.assertNotIn("门户名单由区域网关执行", shown.getvalue())    # 红区门户名单是空的：不印这句
        self.assertIn("红区门户允许访问的来源", shown.getvalue())
        self.assertNotIn("管理台", shown.getvalue())

    def test_release_upgrade_is_root_only_and_rolls_back_when_the_new_release_does_not_verify(self):
        """更换发布包而不重置数据只能在主机上以 root 执行：停服 → 停机备份并换核心镜像 → 启动并验证；
        新版本没有通过验证时自动回到上一个发布包，然后如实报错。"""
        stack = stack_fixture(self.root)
        config = Path(stack.values["HOST_STATE_DIR"]) / "config"
        config.mkdir(parents=True)
        (config / "images.lock.json").write_text(json.dumps({"release_id": "REL-A"}))
        lock = self.root / "REL-B.images.lock.json"
        lock.write_text(json.dumps({"release_id": "REL-B"}))
        upgraded = {"status": "ok", "previous": "REL-A", "release": "REL-B", "snapshot": "/state/changes/upgrade-1",
                    "backup": {"output": "/var/backups/x.tar", "sha256": "c" * 64}}
        calls = []

        def manage(command, *args, **kwargs):
            calls.append((command, args))
            return upgraded if command == "upgrade-release" else {"status": "ok"}

        def ready(release):
            return (200, {}, json.dumps({"configuration": {"release_id": release}}).encode(), None)

        with patch.object(STACK.os, "geteuid", return_value=1000):
            with self.assertRaisesRegex(COMMON.DeployError, "run as root"):
                stack.upgrade_release(str(lock), "d" * 64, "", True)
        self.assertEqual([], calls)
        with patch.object(STACK.os, "geteuid", return_value=0), patch.object(STACK.Stack, "stop") as stop, \
             patch.object(STACK.Stack, "wait_healthy"), patch.object(STACK.Stack, "verify") as verify, \
             patch.object(STACK.Stack, "manage", side_effect=manage), \
             patch.object(STACK.Stack, "get", return_value=ready("REL-B")):
            with self.assertRaisesRegex(COMMON.DeployError, "nothing to install"):
                stack.upgrade_release("", "", "", True)
            with patch("sys.stdin.isatty", return_value=False):                      # 非交互且没有 --yes：不做任何事
                with self.assertRaisesRegex(COMMON.DeployError, "refusing to change"):
                    stack.upgrade_release(str(lock), "d" * 64, "", False)
            with patch("sys.stdin.isatty", return_value=True), patch("builtins.input", return_value="no"):
                with self.assertRaisesRegex(COMMON.DeployError, "cancelled"):
                    stack.upgrade_release(str(lock), "d" * 64, "", False)
            self.assertEqual([], calls)
            with patch("sys.stdin.isatty", return_value=True), patch("builtins.input", return_value="yes"), \
                 patch.object(STACK, "log") as logged:
                self.assertEqual(upgraded, stack.upgrade_release(str(lock), "d" * 64, "", False))
            # 成功时也报出配置快照和停机备份：之后手工回退（manage.sh rollback-release --snapshot …）要用
            summary = "".join(str(call.args[0]) for call in logged.call_args_list if "数据保留" in str(call.args[0]))
            self.assertIn("/state/changes/upgrade-1", summary)
            self.assertIn("/var/backups/x.tar", summary)
            self.assertIn("manage.sh rollback-release", summary)
            stop.assert_called_once_with()
            self.assertEqual([("upgrade-release", ("--image-lock", str(lock), "--expected-sha256", "d" * 64)), ("up", ())], calls)
            verify.assert_called_once_with()
            calls.clear()
            # 验证不通过：回退并重新启动上一个发布包，然后如实报错（带回退前的数据备份在哪）
            verify.side_effect = COMMON.DeployError("verify failed: 1 of 30 checks did not pass")
            # 回退后 verify 仍因同一个原因失败：上一个发布包已在运行，失败原因如实附带报告，不算“回退失败”
            with self.assertRaisesRegex(COMMON.DeployError, "rolled back to REL-A.*verify failed.*Verification still fails.*x\\.tar"):
                stack.upgrade_release(str(lock), "d" * 64, "/var/backups/chosen.tar", True)
            self.assertEqual([("upgrade-release", ("--image-lock", str(lock), "--expected-sha256", "d" * 64,
                                                   "--backup-output", "/var/backups/chosen.tar")),
                              ("up", ()),                                                  # 新版本启动过，验证没有通过
                              ("rollback-release", ("--snapshot", "/state/changes/upgrade-1")), ("up", ())], calls)
            calls.clear()
            # 运行中的核心报告的不是新发布包：同样回退；回退后验证通过，报错里就没有附带的问题
            verify.side_effect = None
            with patch.object(STACK.Stack, "get", return_value=ready("REL-A")):
                with self.assertRaisesRegex(COMMON.DeployError, "reports release REL-A, not REL-B") as failed:
                    stack.upgrade_release(str(lock), "d" * 64, "", True)
            self.assertNotIn("still fails", str(failed.exception))
            self.assertEqual(("rollback-release", ("--snapshot", "/state/changes/upgrade-1")), calls[2])
            calls.clear()
            # 回退本身也失败：说明服务已停止，并留下快照与备份的位置
            def failing(command, *args, **kwargs):
                if command == "rollback-release":
                    calls.append((command, args))
                    raise COMMON.DeployError("manage.sh rollback-release failed")
                return manage(command, *args, **kwargs)
            verify.side_effect = COMMON.DeployError("verify failed")
            with patch.object(STACK.Stack, "manage", side_effect=failing):
                with self.assertRaisesRegex(COMMON.DeployError, "rollback failed too.*service is stopped.*upgrade-1.*x\\.tar"):
                    stack.upgrade_release(str(lock), "d" * 64, "", True)
            self.assertEqual([("upgrade-release", ("--image-lock", str(lock), "--expected-sha256", "d" * 64)), ("up", ()),
                              ("rollback-release", ("--snapshot", "/state/changes/upgrade-1"))], calls)

    def test_release_upgrade_starts_the_previous_release_again_when_the_release_was_not_changed(self):
        """manage.sh upgrade-release 失败（这个发布包不能原地安装，或中途失败后已恢复成升级前的样子）：
        服务不能停在停止状态——上一个发布包重新启动，原因照常报告；重新启动也失败时说明服务已停止。"""
        stack = stack_fixture(self.root)
        config = Path(stack.values["HOST_STATE_DIR"]) / "config"
        config.mkdir(parents=True)
        (config / "images.lock.json").write_text(json.dumps({"release_id": "REL-A"}))
        lock = self.root / "REL-B.images.lock.json"
        lock.write_text(json.dumps({"release_id": "REL-B"}))
        calls = []
        refused = COMMON.DeployError('manage.sh upgrade-release failed:\n    {"detail": "this release cannot be installed in place: compose.yaml differs"}')

        def manage(command, *args, **kwargs):
            calls.append((command, args))
            if command == "upgrade-release": raise refused
            return {"status": "ok"}

        with patch.object(STACK.os, "geteuid", return_value=0), patch.object(STACK.Stack, "stop"), \
             patch.object(STACK.Stack, "wait_healthy"), patch.object(STACK.Stack, "manage", side_effect=manage):
            with self.assertRaisesRegex(COMMON.DeployError, "(?s)REL-A is running again.*cannot be installed in place") as failed:
                stack.upgrade_release(str(lock), "d" * 64, "", True)
            self.assertIs(refused, failed.exception.__cause__)                      # 原始原因保留为 cause
            self.assertEqual([("upgrade-release", ("--image-lock", str(lock), "--expected-sha256", "d" * 64)), ("up", ())], calls)
            calls.clear()

            def failing(command, *args, **kwargs):
                calls.append((command, args))
                raise refused if command == "upgrade-release" else COMMON.DeployError("manage.sh up failed")

            with patch.object(STACK.Stack, "manage", side_effect=failing):
                with self.assertRaisesRegex(COMMON.DeployError, "(?s)upgrade-release failed.*up failed.*service is stopped.*run 'start'"):
                    stack.upgrade_release(str(lock), "d" * 64, "", True)
            self.assertEqual([("upgrade-release", ("--image-lock", str(lock), "--expected-sha256", "d" * 64)), ("up", ())], calls)

    def test_release_upgrade_cli_options(self):
        with patch.object(STACK, "Stack") as factory:
            self.assertEqual(0, STACK.main(["--env", "answers", "upgrade-release", "--image-lock",
                                            "/root/sfss-release-B/images.lock.json", "--expected-sha256", "d" * 64, "--yes"]))
            factory.return_value.upgrade_release.assert_called_once_with(
                "/root/sfss-release-B/images.lock.json", "d" * 64, None, True)
            self.assertEqual(0, STACK.main(["--env", "answers", "upgrade-release", "--image-lock", "l", "--expected-sha256", "e",
                                            "--backup-output", "/var/backups/b.tar"]))
            factory.return_value.upgrade_release.assert_called_with("l", "e", "/var/backups/b.tar", False)
        self.assertIn("upgrade-release", STACK.COMMANDS)
        self.assertIn("upgrade-release", (ROOT / "deploy/docker-production-inbound/stack.sh").read_text(encoding="utf-8"))

    def test_gateways_serve_brand_assets_and_the_theme_script_as_static_files(self):
        """登录页引用 /assets/*.png 与 /theme-init.js。网关白名单不放行时，请求在网关就被 404，logo 显示不出来。
        门户页面在本网关域名的根路径上（精确匹配），不再按 /green、/red、/admin 这样的路径区分。"""
        for role in ("green", "red", "admin"):
            template = (ROOT / f"deploy/nginx/{role}-inbound.conf").read_text()
            self.assertEqual(1, template.count(
                f"location = / {{ limit_except GET {{ deny all; }} include /etc/nginx/sfss-in-{role}-proxy.inc; }}"), role)
            pattern = re.search(r"location ~ (\^/\(.*\)\$) \{ limit_except GET", template).group(1)
            rule = re.compile(pattern)
            for served in ("/app.js", "/styles.css", "/theme-init.js",
                           "/assets/logo-horizontal-color.png", "/assets/logo-horizontal-white.png"):
                self.assertIsNotNone(rule.fullmatch(served), (role, served))
            for refused in (f"/{role}", "/", "/assets/../server.py", "/assets/notes.txt", "/assets/sub/logo.png",
                            "/assets/logo.png/x", "/admin.js", "/assets/Logo.png"):
                self.assertIsNone(rule.fullmatch(refused), (role, refused))
        for name in ("logo-horizontal-color.png", "logo-horizontal-white.png", "theme-init.js"):
            self.assertTrue((ROOT / "src/sfss/web" / name).is_file() or (ROOT / "src/sfss/web/assets" / name).is_file(), name)

    @staticmethod
    def release_image(reference, layer):
        """`docker image inspect` 的返回文档：每个镜像的内容不同。"""
        return {"Id": "sha256:" + reference[-1] * 64, "Os": "linux", "Architecture": "amd64", "Created": "2026-01-01T00:00:00Z",
                "Config": {"Env": ["RELEASE=" + reference]}, "RootFS": {"Type": "layers", "Layers": ["sha256:" + layer * 32]}}

    def test_export_release_tags_every_image_and_records_content_fingerprints(self):
        deployment = stack_fixture(self.root).deployment
        names = ("PYTHON_IMAGE", "NGINX_IMAGE", "CLAMAV_IMAGE", "CORE_IMAGE", "UPDATER_IMAGE", "S3_IMAGE")
        lock = {name: "sha256:" + str(n) * 64 for n, name in enumerate(names)}
        lock.update({name + "_ID": lock[name] for name in names})
        calls = []

        def fake_run(args, **keywords):
            calls.append([str(item) for item in args])
            if args[1:3] == ["image", "inspect"]:
                return subprocess.CompletedProcess(args, 0, json.dumps([self.release_image(args[3], args[3][-4:])]))
            return subprocess.CompletedProcess(args, 0, "")

        output = self.root / "release"
        with patch.object(STACK.MANAGE.Deployment, "lock", return_value=lock), \
             patch.object(STACK.MANAGE.subprocess, "run", side_effect=fake_run):
            result = deployment.export_release(output)
            with self.assertRaisesRegex(ValueError, "already holds a release"):
                deployment.export_release(output)
        references = ["sfss-release/" + name[:-len("_IMAGE")].lower() + ":rel-1" for name in names]
        self.assertEqual([["docker", "tag", lock[name], reference] for name, reference in zip(names, references)],
                         [call for call in calls if call[1] == "tag"])
        self.assertEqual([["docker", "save", "-o", str(output / "images.tar"), *references]], [call for call in calls if call[1] == "save"])
        exported = json.loads((output / "images.lock.json").read_text())
        for name, reference in zip(names, references):
            self.assertEqual(reference, exported[name + "_REF"])
            self.assertEqual(STACK.MANAGE.Deployment.image_fingerprint(self.release_image(lock[name], lock[name][-4:])),
                             exported[name + "_FINGERPRINT"])
        self.assertEqual(hashlib.sha256((output / "images.lock.json").read_bytes()).hexdigest(), result["lock_sha256"])

    def test_prebuilt_release_verifies_loaded_content_then_pins_this_hosts_image_ids(self):
        sources = {key + "_IMAGE_SOURCE": key.lower() + ":1" for key in ("PYTHON", "NGINX", "CLAMAV", "S3")}
        deployment = stack_fixture(self.root, **sources).deployment
        names = ("PYTHON", "NGINX", "CLAMAV", "CORE", "UPDATER", "S3")
        documents = {name: self.release_image("sha256:" + str(n) * 64, str(n) * 4) for n, name in enumerate(names)}
        lock = {"format": 1, "source_sha256": deployment.build_source_sha256(),
                "release_id": deployment.values["SFSS_RELEASE_ID"], "python": "3.12.12", **sources}
        for name, document in documents.items():
            lock[name + "_IMAGE"] = lock[name + "_IMAGE_ID"] = "sha256:" + "f" * 64        # 构建机眼中的镜像 ID
            lock[name + "_IMAGE_REF"] = "sfss-release/" + name.lower() + ":rel-1"
            lock[name + "_IMAGE_FINGERPRINT"] = STACK.MANAGE.Deployment.image_fingerprint(document)
        path = self.root / "release" / "images.lock.json"
        path.parent.mkdir()
        loaded = {lock[name + "_IMAGE_REF"]: document for name, document in documents.items()}

        def fake_run(args, **keywords):
            if args[3] in loaded:
                return subprocess.CompletedProcess(args, 0, json.dumps([loaded[args[3]]]))
            return subprocess.CompletedProcess(args, 1, "")

        def write(**changes):
            lock.update(changes)
            path.write_text(json.dumps(lock))
            return hashlib.sha256(path.read_bytes()).hexdigest()

        digest = write()
        with patch.object(STACK.MANAGE.subprocess, "run", side_effect=fake_run):
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                deployment.import_image_lock(path, "0" * 64)
            deployment.values["PYTHON_IMAGE_SOURCE"] = "other:1"
            with self.assertRaisesRegex(ValueError, "SOURCE differs"):
                deployment.import_image_lock(path, digest)
            deployment.values.update(sources)
            approved = lock["CORE_IMAGE_FINGERPRINT"]
            with self.assertRaisesRegex(ValueError, "content differs from the release: CORE_IMAGE"):
                deployment.import_image_lock(path, write(CORE_IMAGE_FINGERPRINT="0" * 64))
            self.assertFalse(deployment.lock_path.exists(), "a tampered image must leave no lock behind")
            digest = write(CORE_IMAGE_FINGERPRINT=approved)
            loaded.pop("sfss-release/nginx:rel-1")
            with self.assertRaisesRegex(ValueError, "not available locally: sfss-release/nginx:rel-1"):
                deployment.import_image_lock(path, digest)
            self.assertFalse(deployment.lock_path.exists(), "a missing image must leave no lock behind")
            loaded["sfss-release/nginx:rel-1"] = documents["NGINX"]
            result = deployment.import_image_lock(path, digest)
        saved = json.loads(deployment.lock_path.read_text())
        for name, document in documents.items():
            self.assertEqual(document["Id"], saved[name + "_IMAGE"])          # 本机的不可变 ID，而不是构建机的
            self.assertEqual(document["Id"], saved[name + "_IMAGE_ID"])
            self.assertEqual("sha256:" + "f" * 64, saved[name + "_IMAGE_RELEASE_ID"])
        self.assertEqual("REL-1", result["release_id"])

    def test_the_outbound_example_answers_are_accepted_by_the_same_kit(self):
        """出站的应答样例用同一个部署包、同一套命令：方向来自 SFSS_DEPLOYMENT_MODE；审批连接器的四项要么都注释着，
        要么一起打开。"""
        sfss_answers = self.root / "sfss-outbound.env"
        content = (ROOT / "deploy/docker-production-inbound/answers.outbound.env.example").read_text()
        secret = self.root / "sso-client-secret"
        secret.write_text(secrets.token_hex(32) + "\n")
        secret.chmod(0o600)
        rules = self.root / "rules.yar"
        rules.write_text("rule empty { condition: false }\n")
        trust = self.root / "enterprise-ca.pem"
        trust.write_text(StandInCA(self.root / "ca").ca("Enterprise-Root")[0].read_text())
        content = (content.replace("/srv/sfss-outbound-production", str(self.root / "state"))
                   .replace("/etc/sfss-outbound-production/secrets", str(self.root / "secrets"))
                   .replace("/etc/sfss-outbound-production/provisioned-tls", str(self.root / "tls"))
                   .replace("/etc/sfss-outbound-production/stack", str(self.root / "stack"))
                   .replace("/etc/sfss-outbound-production/enterprise-ca.pem", str(trust))
                   .replace("/root/sfss-provision/rules/production.yar", str(rules))
                   .replace("/root/sfss-provision/sso-client-secret", str(secret)))
        sfss_answers.write_text(content)
        stack = STACK.Stack(sfss_answers)
        deployment = stack.deployment
        self.assertEqual(("outbound", "/srv/sfss-outbound", "/run/sfss-outbound", "blue-out-sfss.internal", "sfss-out",
                          "sfss-outbound-production", "/var/backups/sfss-outbound"),
                         (deployment.direction, deployment.data_dir, deployment.run_dir, deployment.blue_common_name,
                          deployment.proxy_prefix, deployment.values["COMPOSE_PROJECT_NAME"], deployment.profile["backup_dir"]))
        self.assertEqual(["green", "red", "admin", "landing"], list(stack.ports))
        self.assertFalse(deployment.relay_enabled())                       # 样例里连接器的四项都注释着：只走门户审批
        pems = {}
        for key, name in (("APPROVAL_RELAY_CA_FILE", "ca"), ("APPROVAL_RELAY_CLIENT_CERT", "crt"), ("APPROVAL_RELAY_CLIENT_KEY", "key")):
            pems[key] = self.root / ("relay." + name)
            pems[key].write_text("pem\n")
        uncommented = "".join(line[1:] if line.startswith(("#SFSS_APPROVAL_RELAY_URL", "#APPROVAL_RELAY_")) else line
                              for line in content.splitlines(True))
        uncommented = uncommented.replace("/root/sfss-provision/relay-ca.crt", str(pems["APPROVAL_RELAY_CA_FILE"]))
        uncommented = uncommented.replace("/root/sfss-provision/core-client.crt", str(pems["APPROVAL_RELAY_CLIENT_CERT"]))
        uncommented = uncommented.replace("/root/sfss-provision/core-client.key", str(pems["APPROVAL_RELAY_CLIENT_KEY"]))
        sfss_answers.write_text(uncommented)
        deployment = STACK.Stack(sfss_answers).deployment
        self.assertTrue(deployment.relay_enabled())                         # 四项一起打开：接连接器
        self.assertEqual("https://10.20.30.20:8443/v1/notifications", deployment.relay_settings()["SFSS_APPROVAL_RELAY_URL"])
        self.assertEqual(STACK.MANAGE.sha(pems["APPROVAL_RELAY_CA_FILE"]), deployment.relay_settings()["SFSS_APPROVAL_RELAY_CA_SHA256"])

    def test_example_answers_are_accepted_and_agree_with_the_keycloak_example(self):
        sfss_answers = self.root / "sfss.env"
        content = (ROOT / "deploy/docker-production-inbound/answers.production.env.example").read_text()
        secret = self.root / "sso-client-secret"
        secret.write_text(secrets.token_hex(32) + "\n")
        secret.chmod(0o600)
        rules = self.root / "rules.yar"
        rules.write_text("rule empty { condition: false }\n")
        trust = self.root / "enterprise-ca.pem"
        trust.write_text(StandInCA(self.root / "ca").ca("Enterprise-Root")[0].read_text())
        content = (content.replace("/srv/sfss-inbound-production", str(self.root / "state"))
                   .replace("/etc/sfss-inbound-production/secrets", str(self.root / "secrets"))
                   .replace("/etc/sfss-inbound-production/provisioned-tls", str(self.root / "tls"))
                   .replace("/etc/sfss-inbound-production/stack", str(self.root / "stack"))
                   .replace("/etc/sfss-inbound-production/enterprise-ca.pem", str(trust))
                   .replace("/root/sfss-provision/rules/production.yar", str(rules))
                   .replace("/root/sfss-provision/sso-client-secret", str(secret)))
        sfss_answers.write_text(content)
        stack = STACK.Stack(sfss_answers)
        sso = stack.deployment.sso_settings()
        self.assertEqual(["green", "red", "admin", "landing"], list(stack.ports))
        self.assertEqual(str(secret), str(sso["secret_source"]))
        for role in ("green", "red", "admin"):
            self.assertIn(f"https://{stack.hostnames[role]}:{stack.ports[role]}/v1/auth/sso/callback", sso["redirect_uris"])
        self.assertNotIn(stack.hostnames["landing"], {uri.split("/")[2] for uri in sso["redirect_uris"]})
        self.assertFalse(self.root.joinpath("stack").exists())          # 构造对象时不创建任何目录

        keycloak_answers = self.root / "keycloak.env"
        content = (ROOT / "deploy/keycloak-standalone/keycloak.env.example").read_text()
        admin, database = self.root / "keycloak-admin", self.root / "db-password"
        admin.write_text(secrets.token_urlsafe(24) + "\n")
        database.write_text(secrets.token_urlsafe(24) + "\n")
        for path in (admin, database):
            path.chmod(0o600)
        content = (content.replace("/srv/sfss-keycloak", str(self.root / "kc-state"))
                   .replace("/etc/sfss-keycloak/tls", str(self.root / "kc-tls"))
                   .replace("/etc/sfss-keycloak/stack", str(self.root / "kc-stack"))
                   .replace("/etc/sfss-keycloak/enterprise-ca.pem", str(trust)))
        keycloak_answers.write_text(content)
        keycloak = KEYCLOAK.Keycloak(keycloak_answers)
        self.assertEqual(sso["issuer"], keycloak.origin + "/realms/" + keycloak.values["SFSS_REALM"])
        self.assertEqual(sso["redirect_uris"], keycloak.redirect_uris)
        self.assertEqual(sso["client_id"], keycloak.values["SFSS_CLIENT_ID"])
        self.assertNotIn(keycloak.hostname, set(stack.hostnames.values()))
        self.assertFalse(self.root.joinpath("kc-stack").exists())


# ---------------------------------------------------------------------------
# 独立 Keycloak：客户端配置逻辑（管理接口由本地 HTTPS 服务模拟）
# ---------------------------------------------------------------------------

ADMIN_PASSWORD = secrets.token_urlsafe(24)


class FakeKeycloakAPI(http.server.BaseHTTPRequestHandler):
    realms = {}
    clients = {}
    requests = []

    def _send(self, status, document=None):
        body = json.dumps(document or {}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        if "json" in (self.headers.get("Content-Type") or ""):
            return json.loads(raw or b"{}")
        return dict(item.split("=", 1) for item in raw.decode().split("&") if "=" in item)

    def do_GET(self):
        self.requests.append(("GET", self.path, self.headers.get("Authorization")))
        if self.path == "/realms/master/.well-known/openid-configuration":
            return self._send(200, {"issuer": f"https://{self.headers['Host']}/realms/master"})
        if self.headers.get("Authorization") != "Bearer admin-token":
            return self._send(401, {"error": "invalid_grant"})
        parts = self.path.split("?")
        if parts[0] == "/admin/realms/sfss":
            return self._send(200, {"realm": "sfss"}) if "sfss" in self.realms else self._send(404, {"error": "not_found"})
        if parts[0] == "/admin/realms/sfss/clients":
            wanted = parts[1].split("=", 1)[1]
            # 真实 Keycloak 的客户端表示不含密钥
            return self._send(200, [{key: value for key, value in item.items() if key != "secret"}
                                    for item in self.clients.values() if item["clientId"] == wanted])
        if parts[0].endswith("/client-secret"):
            identifier = parts[0].split("/")[-2]
            return self._send(200, {"type": "secret", "value": self.clients[identifier]["secret"]})
        return self._send(404, {"error": "not_found"})

    def do_POST(self):
        self.requests.append(("POST", self.path, self.headers.get("Authorization")))
        body = self._body()
        if self.path == "/realms/master/protocol/openid-connect/token":
            if body.get("username") == "admin" and body.get("password") == ADMIN_PASSWORD:
                return self._send(200, {"access_token": "admin-token", "token_type": "Bearer"})
            return self._send(401, {"error": "invalid_grant"})
        if self.headers.get("Authorization") != "Bearer admin-token":
            return self._send(401, {"error": "unauthorized"})
        if self.path == "/admin/realms":
            self.realms[body["realm"]] = body
            return self._send(201)
        if self.path == "/admin/realms/sfss/clients":
            identifier = uuid.uuid4().hex
            self.clients[identifier] = dict(body, id=identifier)
            return self._send(201)
        return self._send(404, {"error": "not_found"})

    def do_PUT(self):
        self.requests.append(("PUT", self.path, self.headers.get("Authorization")))
        body = self._body()
        if self.headers.get("Authorization") != "Bearer admin-token":
            return self._send(401, {"error": "unauthorized"})
        identifier = self.path.split("/")[-1]
        # 与真实 Keycloak 一致：更新时不带 secret 就保留原密钥
        self.clients[identifier].update(body)
        return self._send(204)

    def log_message(self, *args):
        pass


class KeycloakClientTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.ca = StandInCA(self.root).ca("Enterprise-Root")
        FakeKeycloakAPI.realms, FakeKeycloakAPI.clients, FakeKeycloakAPI.requests = {}, {}, []
        self.server = LocalHTTPS(self.root, self.ca, "sso.example.internal", FakeKeycloakAPI)
        admin, database, trust = self.root / "admin", self.root / "database", self.root / "trust.pem"
        admin.write_text(ADMIN_PASSWORD + "\n")
        database.write_text(secrets.token_urlsafe(24) + "\n")
        for path in (admin, database):
            path.chmod(0o600)
        trust.write_text(self.ca[0].read_text())
        self.output = self.root / "stack/export/sfss-client-secret"
        values = {"COMPOSE_PROJECT_NAME": "keycloak-test", "HOST_STATE_DIR": str(self.root / "state"),
                  "HOST_TLS_DIR": str(self.root / "tls"), "STACK_DIR": str(self.root / "stack"),
                  "KEYCLOAK_HOSTNAME": "sso.example.internal", "BIND_ADDRESS": "127.0.0.1", "HTTPS_PORT": str(self.server.port),
                  "KEYCLOAK_IMAGE_SOURCE": "quay.io/keycloak/keycloak:26.0", "POSTGRES_IMAGE_SOURCE": "postgres:16",
                  "DB_NAME": "keycloak", "DB_USER": "keycloak", "KEYCLOAK_ADMIN_USERNAME": "admin",
                  "KEYCLOAK_ADMIN_PASSWORD_FILE": str(admin), "DB_PASSWORD_FILE": str(database),
                  "SFSS_REALM": "sfss", "SFSS_CLIENT_ID": "sfss-web",
                  "SFSS_REDIRECT_URIS": ",".join(f"https://{zone}.example.internal:{8442 + n}/v1/auth/sso/callback"
                                                 for n, zone in enumerate(("green", "red", "admin"), 1)),
                  "SFSS_CLIENT_SECRET_OUTPUT": str(self.output), "TRUSTED_CA_FILE": str(trust),
                  "ADCS_CA_CONFIG": "CA01\\CA", "ADCS_SERVER_TEMPLATE": "SFSSWebServer"}
        self.keycloak = KEYCLOAK.Keycloak(write_answers(self.root / "keycloak.env", values))

    def tearDown(self):
        self.server.close()
        self.tmp.cleanup()

    def test_sfss_client_provisions_realm_client_and_exports_the_secret(self):
        self.keycloak.sfss_client()
        self.assertIn("sfss", FakeKeycloakAPI.realms)
        client = next(iter(FakeKeycloakAPI.clients.values()))
        self.assertEqual(("sfss-web", False, True, False, False),
                         (client["clientId"], client["publicClient"], client["standardFlowEnabled"],
                          client["implicitFlowEnabled"], client["directAccessGrantsEnabled"]))
        self.assertEqual("S256", client["attributes"]["pkce.code.challenge.method"])
        self.assertEqual(self.keycloak.redirect_uris, client["redirectUris"])
        self.assertEqual("client-secret", client["clientAuthenticatorType"])
        self.assertFalse(client["fullScopeAllowed"])
        secret = self.output.read_text().strip()
        self.assertEqual(client["secret"], secret)
        self.assertEqual(0o600, self.output.stat().st_mode & 0o777)
        # 再执行一次：更新同一个客户端，保留密钥
        self.keycloak.sfss_client()
        self.assertEqual(secret, self.output.read_text().strip())
        self.assertEqual(1, len(FakeKeycloakAPI.clients))
        # 轮换密钥：客户端更新，导出文件随之变化
        self.keycloak.sfss_client(rotate=True)
        self.assertNotEqual(secret, self.output.read_text().strip())
        self.assertEqual(self.output.read_text().strip(), next(iter(FakeKeycloakAPI.clients.values()))["secret"])
        self.assertEqual(1, len(FakeKeycloakAPI.clients))
        self.assertTrue(all(token == "Bearer admin-token" for method, path, token in FakeKeycloakAPI.requests if path.startswith("/admin/")))
        password_posts = [path for method, path, _ in FakeKeycloakAPI.requests if method == "POST" and path.endswith("/token")]
        self.assertEqual(3, len(password_posts))

    def test_wrong_admin_password_is_reported_without_leaking_it(self):
        Path(self.keycloak.values["KEYCLOAK_ADMIN_PASSWORD_FILE"]).write_text("intentionally-wrong-password\n")
        with self.assertRaisesRegex(COMMON.DeployError, "admin authentication failed"):
            self.keycloak.sfss_client()
        self.assertNotIn(ADMIN_PASSWORD, "".join(str(item) for item in FakeKeycloakAPI.requests))

    def test_answers_are_validated_before_anything_is_created(self):
        for extra, message in (({"KEYCLOAK_HOSTNAME": "https://sso.example.internal"}, "DNS hostname"),
                               ({"HTTPS_PORT": "80"}, "443 or between 1024"),
                               ({"SFSS_REDIRECT_URIS": "https://green.example.internal/green"}, "SFSS_REDIRECT_URIS"),
                               ({"SFSS_CLIENT_SECRET_OUTPUT": "/tmp/outside-stack-secret"}, "inside STACK_DIR"),
                               ({"DB_USER": "key cloak"}, "DB_USER must be")):
            values = {key: value for key, value in (line.split("=", 1) for line in (self.root / "keycloak.env").read_text().splitlines())}
            values.update(extra)
            path = write_answers(self.root / "other.env", values)
            with self.subTest(extra=extra), self.assertRaisesRegex(COMMON.DeployError, message):
                KEYCLOAK.Keycloak(path)
        with self.assertRaisesRegex(COMMON.DeployError, "images are not locked yet"):
            self.keycloak.compose("ps")
        with self.assertRaisesRegex(COMMON.DeployError, "is required in the answers"):
            values.pop("SFSS_REALM")
            KEYCLOAK.Keycloak(write_answers(self.root / "missing.env", values))


if __name__ == "__main__":
    unittest.main()


class PrivateCopyTests(unittest.TestCase):
    def test_copying_a_private_key_creates_it_with_its_mode_from_the_start(self):
        """复制私钥（部署包的 install_server_certificate、内部 PKI、续期同步都用它）：目标文件一创建就是 0600，哪怕
        进程的掩码很宽；目标已存在时原地改写并收紧权限。此前先按掩码写出 0644 再 chmod（2026-12 的安全审计）。"""
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "key.pem"
            source.write_text("A PRIVATE KEY")
            previous = os.umask(0)
            try:
                COMMON.copy_private(source, root / "copy.pem", 0o600)
                COMMON.install_server_certificate(root / "green", "A CERTIFICATE", source)
            finally:
                os.umask(previous)
            self.assertEqual([0o600, 0o600], [COMMON.stat.S_IMODE(path.stat().st_mode) for path in (root / "copy.pem", root / "green" / "server-key.pem")])
            self.assertEqual("A CERTIFICATE", (root / "green" / "server.pem").read_text())
            (root / "copy.pem").chmod(0o644)
            COMMON.copy_private(source, root / "copy.pem")
            self.assertEqual((0o600, "A PRIVATE KEY"), (COMMON.stat.S_IMODE((root / "copy.pem").stat().st_mode), (root / "copy.pem").read_text()))
            (root / "link.pem").symlink_to(root / "copy.pem")
            with self.assertRaises(OSError):                                     # 目标是符号链接：不跟着写
                COMMON.copy_private(source, root / "link.pem")
