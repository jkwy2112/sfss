"""Exercise production cookie/CSRF, gateway TLS, Keycloak SSO sign-in and the ClamAV flow."""
import base64
import hashlib
import html
import json
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.request
from urllib.parse import urlencode, urljoin

KEYCLOAK = "http://keycloak:8080/realms/sfss"
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))   # 夹具的 Keycloak 只在本机回环，不经任何代理


def update_cookies(pairs, jar=None):
    """把响应里的 Set-Cookie（可能同时有多个）并入 cookie 罐，返回 (请求头值, 新罐)。"""
    jar = dict(jar or {})
    for name, value in pairs:
        if name.lower() == "set-cookie":
            first, _, _attributes = value.partition(";")
            if "=" in first:
                key, _, content = first.partition("=")
                jar[key.strip()] = content
    return "; ".join(f"{key}={content}" for key, content in jar.items()), jar


def login_form(document):
    """Keycloak 登录页：登录表单的 action 与该表单内的全部隐藏字段。

    只在登录表单内部取字段：页面上还有语言切换等其它表单，它们同样带隐藏字段。
    """
    match = next((m for m in re.finditer(r"<form\b[^>]*>", document) if "kc-form-login" in m.group(0)), None)
    if not match:
        return None, {}
    end = document.find("</form>", match.end())
    body = document[match.end():end if end >= 0 else len(document)]
    action = re.search(r"action=['\"]([^'\"]+)['\"]", match.group(0))
    fields = {}
    for element in re.findall(r"<input\b[^>]*>", body):
        if re.search(r"type=['\"]hidden['\"]", element):
            name = re.search(r"name=['\"]([^'\"]+)['\"]", element)
            value = re.search(r"value=['\"]([^'\"]*)['\"]", element)
            if name:
                fields[name.group(1)] = html.unescape(value.group(1)) if value else ""
    return (html.unescape(action.group(1)) if action else None), fields


class Smoke:
    def __init__(self, root, project, compose, override, env):
        self.root = Path(root)
        self.cmd = ["docker", "compose", "--env-file", env, "-p", project, "-f", compose, "-f", override]
        self.accounts = json.loads((self.root / "credentials.json").read_text())
        self.settings = json.loads((self.root / "qa.json").read_text())
        self.cookies = {}
        self.count = 0

    def check(self, condition, message):
        if not condition:
            raise RuntimeError(message)
        self.count += 1
        print(f"PASS {self.count}: {message}", flush=True)

    def fetch(self, zone, url, method="GET", raw=None, headers=None):
        """One request from the zone's isolated client container; redirects are returned, never followed."""
        request = {"url": url, "method": method, "headers": headers or {},
                   "body": base64.b64encode(raw or b"").decode()}
        result = subprocess.run(self.cmd + ["exec", "-T", "qa-"+zone, "python3", "/qa/client.py"],
                                input=json.dumps(request), text=True, capture_output=True)
        if result.returncode:
            raise RuntimeError(f"{zone} transport failed: {result.stderr[-800:]}")
        result = json.loads(result.stdout)
        result["pairs"] = [[name, value] for name, value in result.pop("header_list")]
        result["headers"] = dict(result["pairs"])          # 单值视图：重名响应头取最后一个
        result["payload"] = base64.b64decode(result["body"])
        result["text"] = result["payload"].decode("utf-8", "replace")
        try:
            result["json"] = json.loads(result["text"])
        except ValueError:
            result["json"] = {}
        return result

    def request(self, zone, path, method="GET", data=None, raw=None, cookie=None, csrf=True, hostname=None):
        headers = {}
        if cookie:
            headers["Cookie"] = cookie
        if csrf:
            headers["X-SFSS-CSRF"] = "1"
        if data is not None:
            raw = json.dumps(data).encode()
            headers["Content-Type"] = "application/json"
        if isinstance(raw, tuple):
            raw, digest = raw
            headers["X-Part-SHA256"] = digest
        return self.fetch(zone, f"https://{hostname or zone+'-in.sfss.example.internal'}:8443{path}", method, raw, headers)

    def wait_keycloak(self):
        url = f"http://127.0.0.1:{self.settings['keycloak_port']}/realms/sfss/.well-known/openid-configuration"
        for _ in range(90):
            try:
                request = urllib.request.Request(url, headers={"Host": "keycloak:8080"})
                with OPENER.open(request, timeout=5) as response:
                    if response.status == 200 and json.load(response).get("issuer") == KEYCLOAK:
                        self.check(True, "Keycloak imported the sfss realm and publishes its OpenID discovery")
                        return
            except OSError:
                pass
            time.sleep(2)
        raise RuntimeError("Keycloak realm was not ready after 180 seconds")

    def wait_ready(self):
        for _ in range(120):
            try:
                response = self.request("admin", "/ready")
                if response["status"] == 200:
                    self.check(any(x["name"] == "clamav" and x["status"] == "clean"
                                   for x in response["json"].get("scanners", [])), "production readiness reports real ClamAV ready")
                    return
            except RuntimeError:
                pass
            time.sleep(2)
        raise RuntimeError("Production readiness failed after 240 seconds")

    def sso_login(self, zone, user, password=None):
        """Authorization-code sign-in through the fixture's Keycloak.

        Drives the same redirects a browser would: SFSS entry -> Keycloak login page -> credentials ->
        back to the SFSS callback. Returns the session cookie, or None when Keycloak rejected the credentials.
        """
        password = self.accounts[user] if password is None else password
        start = self.fetch(zone, f"https://{zone}-in.sfss.example.internal:8443/v1/auth/sso/login")
        authorize = start["headers"].get("Location", "")
        self.check(start["status"] == 302 and authorize.startswith(KEYCLOAK + "/protocol/openid-connect/auth"),
                   f"{zone} SSO entry redirects to Keycloak's authorization endpoint")
        page = self.fetch(zone, authorize)
        action, fields = login_form(page["text"])
        cookie, jar = update_cookies(page["pairs"])
        self.check(page["status"] == 200 and bool(action) and bool(cookie),
                   "Keycloak serves its login page over the isolated identity network")
        body = urlencode({**fields, "username": user, "password": password, "credentialId": ""}).encode()
        answer = self.fetch(zone, urljoin(authorize, action), "POST", body,
                            {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie})
        cookie, jar = update_cookies(answer["pairs"], jar)
        location = answer["headers"].get("Location", "")
        hops = 0
        while location.startswith(KEYCLOAK) and hops < 5:       # Keycloak 内部跳转（如口令错误回到登录页）
            step = self.fetch(zone, location, headers={"Cookie": cookie})
            cookie, jar = update_cookies(step["pairs"], jar)
            location, hops = step["headers"].get("Location", ""), hops + 1
        portal = f"https://{zone}-in.sfss.example.internal/v1/auth/sso/callback?"
        if not location.startswith(portal):
            return None
        done = self.fetch(zone, location)
        value = done["headers"].get("Set-Cookie", "")
        return value if done["status"] == 302 and "__Host-sfss_session=" in value else None

    def login(self, zone, user):
        value = self.sso_login(zone, user)
        self.check(bool(value) and all(x in value for x in ("__Host-sfss_session=", "Secure", "HttpOnly", "SameSite=Strict", "Path=/")),
                   f"{zone} Keycloak SSO sign-in returns a production secure HttpOnly cookie")
        self.cookies[(zone,user)] = value.split(";", 1)[0]
        return self.cookies[(zone,user)]

    def upload(self, data, name, cookie):
        response = self.request("green", "/v1/uploads", "POST", {
            "direction": "inbound", "filename": name, "total_size": len(data),
            "expected_sha256": hashlib.sha256(data).hexdigest()}, cookie=cookie)
        self.check(response["status"] == 201, "multipart upload session accepted")
        upload_id = response["json"]["id"]
        chunk = response["json"]["chunk_size"]
        for part, offset in enumerate(range(0, len(data), chunk), 1):
            block = data[offset:offset+chunk]
            response = self.request("green", f"/v1/uploads/{upload_id}/parts/{part}", "PUT",
                                    raw=(block, hashlib.sha256(block).hexdigest()), cookie=cookie)
            self.check(response["status"] == 200, f"multipart part {part} SHA256 verified")
        response = self.request("green", f"/v1/uploads/{upload_id}/complete", "POST", cookie=cookie)
        self.check(response["status"] == 202, "multipart assembled and queued for scan")
        return response["json"]["id"]

    def wait_state(self, object_id, cookie):
        for _ in range(90):
            result = self.request("green", f"/v1/objects/{object_id}", cookie=cookie)
            state = result["json"].get("state")
            if state in ("released", "rejected", "quarantined"):
                return state
            time.sleep(1)
        raise RuntimeError("scan verdict deadline exceeded")

    def run(self):
        self.wait_keycloak()
        self.wait_ready()
        probe = self.request("green", "/v1/auth/sso/login?probe=1")
        self.check(probe["status"] == 200 and probe["json"] == {"sso": True} and "Location" not in probe["headers"],
                   "SSO availability probe answers without starting a sign-in")
        self.check(self.sso_login("green", "qa-alice", "intentionally-incorrect") is None,
                   "Keycloak rejects an incorrect password and no SFSS session is issued")
        self.check(self.request("green", "/v1/auth/login", "POST", {"username":"qa-alice", "password": self.accounts["qa-alice"]})["status"] == 401,
                   "no password sign-in path: accounts authenticate only through Keycloak")
        alice_green = self.login("green", "qa-alice")
        alice_red = self.login("red", "qa-alice")
        bob_red = self.login("red", "qa-bob")
        admin = self.login("admin", "qa-admin")
        self.check(self.request("admin", "/v1/admin/network-policy", cookie=admin)["status"] == 200,
                   "bootstrap administrator signs in through Keycloak SSO and manages inbound policy")
        self.check(self.request("admin", "/v1/admin/network-policy", "PUT", {
            "inbound_upload_cidrs": self.settings["upload_cidrs"]}, cookie=admin)["status"] == 200,
            "synthetic isolated green source policy provisioned")
        args = {"direction":"inbound", "filename":"csrf.txt", "total_size":1}
        self.check(self.request("green", "/v1/uploads", "POST", args, cookie=alice_green, csrf=False)["status"] == 403,
                    "cookie mutation without CSRF header denied")
        data = b"Synthetic SFSS production mode multipart QA\n" * 75000
        obj = self.upload(data, "clean.txt", alice_green)
        self.check(self.wait_state(obj, alice_green) == "released", "clean multipart object released after real ClamAV scan")
        download = self.request("red", f"/v1/objects/{obj}/download", cookie=alice_red)
        self.check(download["status"] == 200 and hashlib.sha256(download["payload"]).digest() == hashlib.sha256(data).digest(),
                    "same user downloads the released object with matching SHA256")
        self.check(self.request("red", f"/v1/objects/{obj}/download", cookie=bob_red)["status"] == 404,
                    "different user receives 404 for a private object")
        self.check(self.request("red", "/v1/me", cookie=alice_green)["status"] == 401,
                    "green session replay at the red entrance denied")
        self.check(self.request("green", f"/v1/objects/{obj}/download", cookie=alice_green)["status"] == 404,
                    "download route absent at the green edge")
        self.check(self.request("red", "/v1/uploads", "POST", args, cookie=alice_red)["status"] == 404,
                    "upload route absent at the red edge")
        self.check(self.request("green", "/v1/admin/network-policy", cookie=alice_green)["status"] == 404,
                    "admin metadata route absent at the green edge")
        self.check(self.request("green", "/health", hostname="admin-in.sfss.example.internal")["status"] == 403,
                    "admin gateway source CIDR rejects a green zone client")
        corrupt = self.request("green", "/v1/uploads", "POST", args, cookie=alice_green)["json"]["id"]
        self.check(self.request("green", f"/v1/uploads/{corrupt}/parts/1", "PUT", raw=(b"x", "0"*64), cookie=alice_green)["status"] == 422,
                    "corrupted multipart SHA256 rejected")
        session = self.request("green", f"/v1/uploads/{corrupt}", cookie=alice_green)
        self.check(session["status"] == 200 and session["json"].get("received_bytes") == 0,
                    "rejected part is not acknowledged or stored as received")
        eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        infected = self.upload(eicar, "eicar.txt", alice_green)
        self.check(self.wait_state(infected, alice_green) == "rejected", "EICAR rejected by real ClamAV")
        self.check(self.request("red", f"/v1/objects/{infected}/download", cookie=alice_red)["status"] == 409,
                    "EICAR has no red download")
        yara_object = self.upload(b"SFSS-SYNTHETIC-YARA-PROBE", "yara.txt", alice_green)
        self.check(self.wait_state(yara_object, alice_green) == "rejected", "reviewed QA YARA rule rejects its marker")
        self.check(self.request("red", f"/v1/objects/{yara_object}/download", cookie=alice_red)["status"] == 409,
                    "YARA match has no red download")
        subprocess.run(self.cmd + ["restart", "core"], check=True, stdout=subprocess.DEVNULL)
        self.wait_ready()
        result = self.request("red", f"/v1/objects/{obj}/download", cookie=alice_red)
        self.check(result["status"] == 200 and hashlib.sha256(result["payload"]).digest() == hashlib.sha256(data).digest(),
                    "released object and SSO cookie survive a core restart")
        print(f"ALL {self.count} CHECKS PASSED: Keycloak SSO + production settings + real ClamAV; the target enterprise identity provider remains untested.")


if __name__ == "__main__":
    Smoke(*sys.argv[1:]).run()
