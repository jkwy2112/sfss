"""One HTTPS request in an isolated zone container; stdin never goes to logs."""
import base64
import http.client
import json
import ssl
import sys
from urllib.parse import urlsplit

request = json.load(sys.stdin)
target = urlsplit(request["url"])
context = ssl.create_default_context(cafile="/qa/edge-ca.pem")
connection = http.client.HTTPSConnection(target.hostname, target.port or 8443, context=context, timeout=20)
connection.request(request.get("method", "GET"), target.path,
                   base64.b64decode(request.get("body", "")), request.get("headers", {}))
response = connection.getresponse()
print(json.dumps({"status": response.status, "headers": dict(response.getheaders()),
                  "body": base64.b64encode(response.read()).decode()}))
connection.close()
