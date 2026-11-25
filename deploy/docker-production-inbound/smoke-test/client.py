"""One HTTP(S) request in an isolated zone container; stdin never goes to logs.

The zone gateways are reached over HTTPS with the synthetic edge CA. Plain HTTP is
used only for the fixture's own Keycloak on the isolated identity network.
Redirects are never followed: the caller inspects Location and Set-Cookie itself.
"""
import base64
import http.client
import json
import ssl
import sys
from urllib.parse import urlsplit

request = json.load(sys.stdin)
target = urlsplit(request["url"])
if target.scheme == "https":
    context = ssl.create_default_context(cafile="/qa/edge-ca.pem")
    # The fixture exposes public HTTPS origins on container port 8443.
    connection = http.client.HTTPSConnection(target.hostname, target.port or 8443, context=context, timeout=20)
else:
    connection = http.client.HTTPConnection(target.hostname, target.port or 80, timeout=20)
path = target.path or "/"
if target.query:
    path += "?" + target.query
body = base64.b64decode(request.get("body", ""))
connection.putrequest(request.get("method", "GET"), path, skip_host="Host" in request.get("headers", {}))
for name, value in request.get("headers", {}).items():
    connection.putheader(name, str(value))
if body or request.get("method", "GET") in ("POST", "PUT"):
    connection.putheader("Content-Length", str(len(body)))
connection.endheaders(body)
response = connection.getresponse()
print(json.dumps({"status": response.status,
                  "header_list": [[name, value] for name, value in response.getheaders()],
                  "body": base64.b64encode(response.read()).decode()}))
connection.close()
