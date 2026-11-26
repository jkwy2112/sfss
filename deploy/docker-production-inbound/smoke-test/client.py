"""One HTTPS(S) request in an isolated zone container; stdin never goes to logs.

Gateways, the landing entry and Keycloak are reached over HTTPS with the deployment CA. Plain
HTTP remains available for fixture diagnostics only. Redirects are never followed: the caller
inspects Location and Set-Cookie itself. ``sni`` overrides the TLS server name to prove that
entries reject handshakes for foreign names.
"""
import base64
import http.client
import json
import socket
import ssl
import sys
from urllib.parse import urlsplit

request = json.load(sys.stdin)
target = urlsplit(request["url"])
# The fixture exposes public HTTPS origins on container port 8443.
port = target.port or (8443 if target.scheme == "https" else 80)
headers = request.get("headers", {})
if target.scheme == "https":
    context = ssl.create_default_context(cafile="/qa/edge-ca.pem")
    connection = http.client.HTTPSConnection(target.hostname, port, context=context, timeout=20)
    if request.get("sni"):
        raw = socket.create_connection((target.hostname, port), timeout=20)
        connection.sock = context.wrap_socket(raw, server_hostname=request["sni"])
else:
    connection = http.client.HTTPConnection(target.hostname, port, timeout=20)
path = target.path or "/"
if target.query:
    path += "?" + target.query
body = base64.b64decode(request.get("body", ""))
connection.putrequest(request.get("method", "GET"), path, skip_host="Host" in headers)
for name, value in headers.items():
    connection.putheader(name, str(value))
if body or request.get("method", "GET") in ("POST", "PUT"):
    connection.putheader("Content-Length", str(len(body)))
connection.endheaders(body)
response = connection.getresponse()
print(json.dumps({"status": response.status,
                  "header_list": [[name, value] for name, value in response.getheaders()],
                  "body": base64.b64encode(response.read()).decode()}))
connection.close()
