"""邮件发送的真实链路：对着一个进程内的最小 SMTP 服务器（STARTTLS）连发两封。

此前的单测都把 notify_email.send 整个替换掉，所以“同一进程里第二封邮件必然失败”的缺陷——TLS 上下文的缓存函数
第二次调用时引用了没赋值的局部变量——一直没被发现，直到本机联调才暴露。这里不再替换 send：真的握手、真的加密、
真的把邮件交出去。
"""
import email
import email.policy
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from sfss import notify_email


class Sink:
    """最小的 ESMTP 服务器：EHLO / STARTTLS / MAIL / RCPT / DATA / RSET / NOOP / QUIT。只监听回环地址。"""

    def __init__(self, cert, key):
        self.cert, self.key, self.received, self.secured = cert, key, [], []
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.socket.bind(("127.0.0.1", 0))
        self.socket.listen(8)
        self.port = self.socket.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def close(self):
        self.socket.close()

    def _accept(self):
        while True:
            try:
                connection, _ = self.socket.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(connection,), daemon=True).start()

    @staticmethod
    def _line(stream):
        line = b""
        while not line.endswith(b"\r\n"):
            line += stream.recv(1)                       # 逐字节读：STARTTLS 之后不能多读一个字节
        return line[:-2]

    def _serve(self, connection):
        connection.sendall(b"220 sink ready\r\n")
        secure, recipients = False, []
        try:
            while True:
                line = self._line(connection)
                verb = line.upper()
                if verb.startswith(b"EHLO") or verb.startswith(b"HELO"):
                    connection.sendall(b"250-sink\r\n" + (b"" if secure else b"250-STARTTLS\r\n") + b"250 SIZE 1048576\r\n")
                elif verb.startswith(b"STARTTLS") and not secure:
                    connection.sendall(b"220 go ahead\r\n")
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    context.load_cert_chain(self.cert, self.key)
                    connection = context.wrap_socket(connection, server_side=True)
                    secure = True
                elif verb.startswith(b"MAIL FROM:"):
                    recipients = []
                    connection.sendall(b"250 ok\r\n")
                elif verb.startswith(b"RCPT TO:"):
                    recipients.append(line[8:].decode())
                    connection.sendall(b"250 ok\r\n")
                elif verb == b"DATA":
                    connection.sendall(b"354 go\r\n")
                    body = b""
                    while not body.endswith(b"\r\n.\r\n"):
                        body += connection.recv(65536)
                    self.received.append((secure, recipients, email.message_from_bytes(body[:-5], policy=email.policy.default)))
                    connection.sendall(b"250 queued\r\n")
                elif verb in (b"RSET", b"NOOP"):
                    connection.sendall(b"250 ok\r\n")
                elif verb == b"QUIT":
                    connection.sendall(b"221 bye\r\n")
                    return
                else:
                    connection.sendall(b"502 no\r\n")
        except (ConnectionError, ssl.SSLError, OSError):
            pass
        finally:
            self.secured.append(secure)
            try:
                connection.close()
            except OSError:
                pass


class RealSmtpTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("openssl"), "openssl is needed to mint test certificates")
    def test_consecutive_emails_are_both_delivered_over_starttls(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)

            def openssl(*args):
                subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=root)
            openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.crt", "-days", "2",
                    "-subj", "/CN=mail-ca", "-addext", "basicConstraints=critical,CA:TRUE",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign")
            (root / "server.ext").write_text("subjectAltName=IP:127.0.0.1\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                                             "extendedKeyUsage=serverAuth\n")
            openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN=127.0.0.1")
            openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-out", "server.crt",
                    "-days", "2", "-extfile", "server.ext")
            sink = Sink(str(root / "server.crt"), str(root / "server.key"))
            try:
                context = ssl.create_default_context(cafile=str(root / "ca.crt"))       # 只信任这把测试 CA
                context.minimum_version = ssl.TLSVersion.TLSv1_2
                settings = {"security": "starttls", "host": "127.0.0.1", "port": sink.port, "username": "", "sender": "sfss@example.internal"}
                with patch.object(notify_email, "_CONTEXT", context):
                    notify_email.send(settings, "", settings["sender"], "one@example.internal", "第一封", "正文一\n第二行")
                    notify_email.send(settings, "", settings["sender"], "two@example.internal", "第二封", "正文二")
            finally:
                sink.close()
            self.assertEqual([("第一封", ["one@example.internal"]), ("第二封", ["two@example.internal"])],
                             [(message["Subject"], [str(address) for address in message["To"].addresses])
                              for _secure, _recipients, message in sink.received])
            self.assertTrue(all(secure for secure, _recipients, _message in sink.received))        # 两封都走了 STARTTLS
            self.assertEqual("正文一\n第二行", sink.received[0][2].get_content().replace("\r\n", "\n").rstrip("\n"))
            self.assertEqual("approval", sink.received[1][2]["X-SFSS-Notify"])
            self.assertEqual(("<one@example.internal>", "sfss@example.internal"), (str(sink.received[0][1][0]), str(sink.received[0][2]["From"])))

    def test_the_cached_context_is_reused_and_requires_tls12(self):
        with patch.object(notify_email, "_CONTEXT", None):
            first, second = notify_email._tls_context(), notify_email._tls_context()
        self.assertIs(first, second)
        self.assertEqual(ssl.TLSVersion.TLSv1_2, first.minimum_version)
        self.assertTrue(first.check_hostname)


if __name__ == "__main__":
    unittest.main()
