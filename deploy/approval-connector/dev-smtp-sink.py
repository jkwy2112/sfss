#!/usr/bin/env python3
"""本机联调用的邮件接收器：核心把审批邮件发到这里，邮件存成文件并打印出来。

只说最小的 ESMTP（EHLO / STARTTLS / MAIL / RCPT / DATA / RSET / NOOP / QUIT），不转发、不认证、只监听回环地址。
核心要求邮件传输必须加密（STARTTLS 或 SSL），所以这里用 dev-certs.sh 生成的证书做 STARTTLS；核心进程要信任
这把证书——core.env 里把 SSL_CERT_FILE 指向“系统证书库 + 本地 CA”的合并文件。

    python3 dev-smtp-sink.py --cert dev/tls/public.crt --key dev/tls/public.key --spool dev/mailbox [--port 2625]

收到的邮件在 spool 目录里一封一个 .eml 文件；标准输出会打印主题和正文（里面有处理链接）。
"""
import argparse
import email
import email.policy
import re
import socket
import ssl
import threading
import time
from pathlib import Path


def read_line(stream):
    line = b""
    while not line.endswith(b"\r\n"):
        byte = stream.recv(1)                      # 一字节一字节读：STARTTLS 之后不能多读一个字节
        if not byte:
            raise ConnectionError("client closed the connection")
        line += byte
    return line[:-2]


def handle(connection, options, number):
    try:
        connection.sendall(b"220 localhost SFSS dev mail sink ready\r\n")
        secure, sender, recipients = False, "", []
        while True:
            try:
                line = read_line(connection)
            except (ConnectionError, ssl.SSLError):
                return
            verb = line.upper()
            if verb.startswith(b"EHLO") or verb.startswith(b"HELO"):
                connection.sendall(b"250-localhost\r\n" + (b"" if secure else b"250-STARTTLS\r\n") + b"250 SIZE 10485760\r\n")
            elif verb.startswith(b"STARTTLS") and not secure:
                connection.sendall(b"220 go ahead\r\n")
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(options.cert, options.key)
                connection = context.wrap_socket(connection, server_side=True)
                secure, sender, recipients = True, "", []
            elif verb.startswith(b"MAIL FROM:"):
                sender = line.decode("utf-8", errors="replace")[10:].strip(); recipients = []
                connection.sendall(b"250 ok\r\n")
            elif verb.startswith(b"RCPT TO:"):
                recipients.append(line.decode("utf-8", errors="replace")[8:].strip()); connection.sendall(b"250 ok\r\n")
            elif verb == b"DATA":
                if not recipients:
                    connection.sendall(b"503 no recipients\r\n"); continue
                connection.sendall(b"354 end data with <CR><LF>.<CR><LF>\r\n")
                body = b""
                while not body.endswith(b"\r\n.\r\n"):
                    body += connection.recv(65536)
                number += 1
                target = Path(options.spool) / f"{number:04d}.eml"
                target.write_bytes(body[:-5] + b"\r\n")
                message = email.message_from_bytes(body, policy=email.policy.default)
                text = message.get_body(preferencelist=("plain",)).get_content() if message.is_multipart() else message.get_content()
                print(f"--- 邮件 {number}：{message['Subject']} → {', '.join(recipients)}（{target}）\n{text}", flush=True)
                connection.sendall(b"250 ok queued\r\n")
            elif verb in (b"RSET", b"NOOP"):
                connection.sendall(b"250 ok\r\n")
            elif verb == b"QUIT":
                connection.sendall(b"221 bye\r\n"); return
            else:
                connection.sendall(b"502 not implemented\r\n")
    except (ConnectionError, ssl.SSLError, OSError) as exc:
        print(f"connection ended: {type(exc).__name__}: {exc}", flush=True)
    finally:
        try:
            connection.close()
        except OSError:
            pass


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cert", required=True); parser.add_argument("--key", required=True)
    parser.add_argument("--spool", required=True, help="存邮件的目录")
    parser.add_argument("--port", type=int, default=2625)
    options = parser.parse_args()
    Path(options.spool).mkdir(parents=True, exist_ok=True)
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", options.port)); server.listen(16)
    print(f"dev mail sink listening on 127.0.0.1:{options.port}; spool {options.spool}", flush=True)
    counter = [0]
    while True:
        connection, _ = server.accept()
        counter[0] += 1
        threading.Thread(target=handle, args=(connection, options, counter[0]), daemon=True).start()


if __name__ == "__main__":
    main()
