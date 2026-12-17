"""Exercise production cookie/CSRF, gateway TLS, the strict landing entry, sign-in through an independently
deployed identity provider (HTTPS) and the ClamAV flow — for the deployment's direction (direction.py).

inbound:  green multipart upload -> real ClamAV/YARA scan -> released -> the same user downloads it at red.
outbound: red multipart upload with a purpose -> real ClamAV/YARA scan -> classification -> the in-platform
          approval workflow, configured here through the console and decided by a different fixture account at
          the zone portal that is an approval entrance (the download portal by default; the upload portal is
          refused until an administrator opens it) -> released -> the same user downloads it at green.
bidirectional: one core carrying both legs — every transfer check runs once per leg (inbound first, then outbound
          with its approval), plus what only a bidirectional deployment has: an upload route at both data edges,
          where the core alone decides which zone may submit which direction.
"""
import base64
import hashlib
import html
import json
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit

from direction import LANDING_HOST, ZONES, fixture, legs

UPLOADER, APPROVER = "qa-alice", "qa-bob"        # fixture accounts: the applicant, and the approver of the outbound flow
PURPOSE = "Synthetic QA handoff for the isolated outbound smoke; it carries no real data"
LEVEL = "一级"                                    # the one level the outbound flow's workflow has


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
        self.direction = fixture(self.root)
        self.hosts = self.direction["portal_hosts"]
        self.legs = legs(self.direction)          # one transfer direction for a single-direction deployment, both for a bidirectional one
        self.cmd = ["docker", "compose", "--env-file", env, "-p", project, "-f", compose, "-f", override]
        self.accounts = json.loads((self.root / "credentials.json").read_text())
        self.settings = json.loads((self.root / "qa.json").read_text())
        self.keycloak = f"https://{self.direction['keycloak_host']}:8443/realms/sfss"
        # 夹具容器在内部网络里直连各容器（容器端口 8443）；宿主机发布端口只供 operations.py 使用。
        self.landing = f"https://{LANDING_HOST}:8443"
        self.cookies = {}
        self.count = 0
        self.digest = None                       # SHA-256 of the clean transfer, set when it is uploaded
        self.use_leg(self.legs[0])

    def use_leg(self, leg):
        """Switch to one transfer direction: its upload and download portals, the route a transfer is read and
        downloaded on, and what the scan pipeline calls the outcomes. run() takes each leg of the deployment in turn."""
        self.leg = leg
        self.inbound = leg["inbound"]
        # Uploads arrive at the upload zone and downloads leave from the download zone: green -> red inbound, red -> green outbound.
        self.up, self.down = leg["upload_zone"], leg["download_zone"]
        self.route = "/v1/objects" if self.inbound else "/v1/outbound"       # where a transfer is read and downloaded
        self.word = "object" if self.inbound else "transfer"
        self.rejected = "rejected" if self.inbound else "quarantined"       # what the scan pipeline calls a failed scan
        self.verdicts = (("released", "rejected", "quarantined") if self.inbound else
                         ("pending_approval", "released_to_green", "approval_rejected", "quarantined", "expired"))

    def check(self, condition, message):
        if not condition:
            raise RuntimeError(message)
        self.count += 1
        print(f"PASS {self.count}: {message}", flush=True)

    def fetch(self, zone, url, method="GET", raw=None, headers=None, sni=None):
        """One request from the zone's isolated client container; redirects are returned, never followed."""
        request = {"url": url, "method": method, "headers": headers or {},
                   "body": base64.b64encode(raw or b"").decode()}
        if sni:
            request["sni"] = sni
        result = subprocess.run(self.cmd + ["exec", "-T", "qa-"+zone, "python3", "/qa/client.py"],
                                input=json.dumps(request), text=True, capture_output=True)
        if result.returncode:
            detail = (result.stderr.strip().splitlines() or ["transport failed"])[-1][:160]
            raise RuntimeError(f"{zone} transport failed: {detail}")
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
        return self.fetch(zone, f"https://{hostname or self.hosts[zone]}:8443{path}", method, raw, headers)

    def wait_keycloak(self):
        """Keycloak must answer over HTTPS with a certificate issued by the deployment's trusted CA."""
        deadline = time.monotonic() + 240
        while time.monotonic() < deadline:
            try:
                response = self.fetch("green", self.keycloak + "/.well-known/openid-configuration")
                if response["status"] == 200 and response["json"].get("issuer") == self.keycloak:
                    self.check(True, "Keycloak serves HTTPS with a trusted certificate and publishes its discovery")
                    return
            except RuntimeError:
                pass                                   # 容器仍在启动
            time.sleep(2)
        raise RuntimeError("Keycloak was not ready over HTTPS after 240 seconds")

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
        start = self.fetch(zone, f"https://{self.hosts[zone]}:8443/v1/auth/sso/login")
        authorize = start["headers"].get("Location", "")
        self.check(start["status"] == 302 and authorize.startswith(self.keycloak + "/protocol/openid-connect/auth"),
                   f"{zone} SSO entry redirects to Keycloak's authorization endpoint (core verified Keycloak over HTTPS)")
        forwarded = (parse_qs(urlsplit(authorize).query).get("redirect_uri") or [""])[0]
        self.check(forwarded == f"https://{self.hosts[zone]}:8443/v1/auth/sso/callback",
                   f"{zone} portal forwards the original host and port for the SSO callback")
        page = self.fetch(zone, authorize)
        action, fields = login_form(page["text"])
        cookie, jar = update_cookies(page["pairs"])
        self.check(page["status"] == 200 and bool(action) and bool(cookie),
                   "Keycloak serves its login page over HTTPS")
        body = urlencode({**fields, "username": user, "password": password, "credentialId": ""}).encode()
        answer = self.fetch(zone, urljoin(authorize, action), "POST", body,
                            {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie})
        cookie, jar = update_cookies(answer["pairs"], jar)
        location = answer["headers"].get("Location", "")
        hops = 0
        while location.startswith(self.keycloak) and hops < 5:       # Keycloak 内部跳转（如口令错误回到登录页）
            step = self.fetch(zone, location, headers={"Cookie": cookie})
            cookie, jar = update_cookies(step["pairs"], jar)
            location, hops = step["headers"].get("Location", ""), hops + 1
        portal = f"https://{self.hosts[zone]}:8443/v1/auth/sso/callback?"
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

    def upload(self, data, name, cookie, purpose=None):
        """A multipart upload in the leg's direction at its upload portal; returns the transfer's id."""
        session = {"direction": self.leg["flow"], "filename": name, "total_size": len(data),
                   "expected_sha256": hashlib.sha256(data).hexdigest()}
        if purpose:
            session["purpose"] = purpose                  # what the approver reads before deciding: outbound only
        response = self.request(self.up, "/v1/uploads", "POST", session, cookie=cookie)
        self.check(response["status"] == 201 and response["json"].get("purpose", "") == (purpose or ""),
                   "multipart upload session accepted" + (" with its purpose" if purpose else ""))
        upload_id = response["json"]["id"]
        chunk = response["json"]["chunk_size"]
        for part, offset in enumerate(range(0, len(data), chunk), 1):
            block = data[offset:offset+chunk]
            response = self.request(self.up, f"/v1/uploads/{upload_id}/parts/{part}", "PUT",
                                    raw=(block, hashlib.sha256(block).hexdigest()), cookie=cookie)
            self.check(response["status"] == 200, f"multipart part {part} SHA256 verified")
        response = self.request(self.up, f"/v1/uploads/{upload_id}/complete", "POST", cookie=cookie)
        self.check(response["status"] == 202, "multipart assembled and queued for scan")
        return response["json"]["id"]

    def wait_state(self, transfer_id, cookie):
        """The transfer's record once the scan pipeline has decided (released, waiting for approval or failed)."""
        status, state = None, None
        for _ in range(90):
            result = self.request(self.up, f"{self.route}/{transfer_id}", cookie=cookie)
            status, state = result["status"], result["json"].get("state")
            if state in self.verdicts:
                return result["json"]
            time.sleep(1)
        raise RuntimeError(f"the {self.word} did not reach one of {self.verdicts} within 90 s: "
                           f"last HTTP {status} state {state!r}")

    def landing_checks(self):
        """The entry routes strictly by source network and exposes nothing else."""
        expected = self.settings["landing"]
        for zone in ("green", "red"):
            answer = self.fetch(zone, self.landing + "/")
            self.check(answer["status"] == 302 and answer["headers"].get("Location") == expected[zone],
                       f"landing entry routes a visitor from the {zone} network to the {zone} portal")
        self.check(self.fetch("admin", self.landing + "/")["status"] == 403,
                   "landing entry does not treat the management network as a data zone")
        answer = self.fetch("green", self.landing + "/admin")
        self.check(answer["status"] == 404, "landing entry hides /admin from data-zone networks")
        answer = self.fetch("admin", self.landing + "/admin")
        self.check(answer["status"] == 302 and answer["headers"].get("Location") == expected["admin"],
                   "landing entry routes management networks to the admin portal")
        answer = self.fetch("green", self.landing + "/", "POST", b"payload")
        self.check(answer["status"] == 405, "landing entry refuses methods other than GET/HEAD")
        answer = self.fetch("green", self.landing + "/v1/me")
        self.check(answer["status"] == 404 and "Set-Cookie" not in answer["headers"],
                   "landing entry proxies no API and sets no cookie")
        answer = self.fetch("green", self.landing + "/")
        self.check("Strict-Transport-Security" in answer["headers"] and "Content-Security-Policy" in answer["headers"],
                   "landing entry sends strict transport and content security headers")
        try:
            self.fetch("green", self.landing + "/", sni="unrelated.example.internal")
            rejected = False
        except RuntimeError:
            rejected = True
        self.check(rejected, "landing entry rejects a TLS handshake for a foreign server name")

    def approval_configuration(self, admin):
        """Through the console, as an administrator does before the first outbound request: the in-platform workflow is
        defined with a different fixture account as its approver, and outbound approval is switched to it."""
        definition = {"enabled": True, "name": "外发审批", "remind_after_minutes": 60, "remind_repeat_minutes": 0,
                      "level_names": [LEVEL], "levels": [{"name": LEVEL, "approvers": [APPROVER]}],
                      "email": {"notify": False, "host": "", "port": 587, "security": "starttls", "username": "", "sender": "",
                                "portal_url": ""}}
        response = self.request("admin", "/v1/admin/approval-workflow", "PUT", definition, cookie=admin)
        saved = response["json"].get("workflow") or {}
        self.check(response["status"] == 200 and saved.get("enabled") is True and
                   [level.get("approvers") for level in saved.get("levels", [])] == [[APPROVER]],
                   "the console saves a one-level approval workflow whose approver is not the applicant")
        # The policy takes the workflow provider only once the workflow can be used: a request would otherwise wait for nobody.
        policy = self.request("admin", "/v1/admin/outbound-policy", "PUT", {
            "enabled": True, "approval_provider": "workflow", "approval_timeout_hours": 24, "download_ttl_hours": 24}, cookie=admin)
        self.check(policy["status"] == 200 and policy["json"].get("approval_provider") == "workflow",
                   "outbound policy enabled with the in-platform workflow as its approval provider")
        directions = self.request("admin", "/v1/admin/effective-policy", cookie=admin)["json"].get("directions") or {}
        outbound = directions.get("outbound") or {}
        # This runs before the per-leg loop, with the first leg current: take the outbound leg's zones explicitly.
        submitting, landing = next((leg["upload_zone"], leg["download_zone"]) for leg in self.legs if not leg["inbound"])
        self.check((directions.get("inbound") or {}).get("deployed") is (len(self.legs) == 2) and outbound.get("deployed") is True
                   and outbound.get("enabled") is True
                   and (outbound.get("source_zone"), outbound.get("destination_zone")) == (submitting, landing)
                   and (outbound.get("approval") or {}).get("workflow", {}).get("ready") is True
                   and set(outbound.get("upload_source_cidrs") or []) == set(self.settings["upload_cidrs"]),
                   "the effective policy shows the outbound direction: its zones, the ready workflow and the upload sources"
                   + (" (the inbound direction is deployed on the same core)" if len(self.legs) == 2 else " alone"))

    def inbound_transfer(self, obj, alice_up, alice_down, bob_up, bob_down):
        """green upload -> scan -> released -> red download (the edge checks follow in run())."""
        self.check(self.wait_state(obj, alice_up).get("state") == "released", "clean multipart object released after real ClamAV scan")
        download = self.request(self.down, f"/v1/objects/{obj}/download", cookie=alice_down)
        self.check(download["status"] == 200 and hashlib.sha256(download["payload"]).hexdigest() == self.digest,
                    "same user downloads the released object with matching SHA256")
        self.check(self.request(self.down, f"/v1/objects/{obj}/download", cookie=bob_down)["status"] == 404,
                    "different user receives 404 for a private object")

    def outbound_transfer(self, obj, alice_up, alice_down, bob_up, bob_down):
        """red upload -> scan + classification -> pending approval -> approved by the designated approver at the zone
        portal that is an approval entrance (the download portal by default; the upload portal is refused) -> green
        download. The applicant can neither see nor decide their own request."""
        waiting = self.wait_state(obj, alice_up)
        self.check(waiting.get("state") == "pending_approval" and waiting.get("classification") == "GENERAL"
                   and waiting.get("approval_provider") == "workflow" and waiting.get("purpose") == PURPOSE,
                   "clean multipart transfer scanned, classified GENERAL and waiting for the in-platform approval")
        # The approval entrances are a setting of the workflow: by default only the portal where an approved file
        # lands may handle approvals. The portal the file was submitted from is refused (403) until an administrator
        # opens it in the console.
        closed = self.request(self.up, "/v1/approvals/pending", cookie=bob_up)
        self.check(closed["status"] == 403 and "approval entrance" in closed["json"].get("error", ""),
                   "the upload portal is not an approval entrance by default: the approver's to-do list is refused there (403)")
        todo = self.request(self.down, "/v1/approvals/pending", cookie=bob_down)
        rows = todo["json"].get("requests") or []
        first = rows[0] if rows else {}
        self.check(todo["status"] == 200 and [row.get("id") for row in rows] == [obj] and first.get("uploader") == UPLOADER
                   and first.get("approvers") == [APPROVER] and first.get("purpose") == PURPOSE and first.get("current_level") == 1,
                   "the approver's to-do list at the download portal holds the request with its purpose")
        own = self.request(self.down, "/v1/approvals/pending", cookie=alice_down)
        self.check(own["status"] == 200 and own["json"] == {"requests": []},
                   "the applicant has no to-do entry: nobody is to approve their own request")
        evidence = self.request(self.down, f"/v1/approvals/pending/{obj}/evidence", cookie=bob_down)
        self.check(evidence["status"] == 200 and evidence["json"].get("id") == obj and "facts" in evidence["json"],
                   "the approver's evidence of the request is served through the zone gateway")
        decision = {"approved": True, "comment": "approved in the isolated outbound smoke"}
        self.check(self.request(self.down, f"/v1/outbound/{obj}/decision", "POST", decision, cookie=alice_down)["status"] == 403,
                   "the applicant cannot decide their own request")
        refused = self.request(self.up, f"/v1/outbound/{obj}/decision", "POST", decision, cookie=bob_up)
        self.check(refused["status"] == 403 and "approval entrance" in refused["json"].get("error", ""),
                   "the approver cannot decide at the upload portal: it is not an approval entrance (403)")
        self.check(self.request(self.down, f"/v1/outbound/{obj}/download", cookie=alice_down)["status"] == 409,
                   "nothing downloads before the approval")
        approved = self.request(self.down, f"/v1/outbound/{obj}/decision", "POST", decision, cookie=bob_down)
        history = (approved["json"].get("approval") or {}).get("history") or []
        self.check(approved["status"] == 200 and approved["json"].get("state") == "released_to_green"
                   and [(step.get("username"), step.get("decision")) for step in history] == [(APPROVER, "approved")],
                   "the designated approver approves at the download portal; the transfer is released to the download zone")
        listed = self.request(self.down, "/v1/outbound", cookie=alice_down)
        self.check(listed["status"] == 200 and [row.get("id") for row in listed["json"].get("transfers") or []] == [obj],
                   "the download portal lists the approved release to its submitter")
        download = self.request(self.down, f"/v1/outbound/{obj}/download", cookie=alice_down)
        self.check(download["status"] == 200 and hashlib.sha256(download["payload"]).hexdigest() == self.digest,
                    "same user downloads the released transfer with matching SHA256")
        self.check(self.request(self.down, f"/v1/outbound/{obj}/download", cookie=bob_down)["status"] == 404,
                    "different user receives 404 for a private transfer")
        done = self.request(self.down, "/v1/approvals/pending", cookie=bob_down)
        self.check(done["status"] == 200 and done["json"] == {"requests": []},
                   "the to-do list is empty once the request is approved")
        # The uploader may stop a running scan at the upload edge only: there a finished transfer is refused by the core
        # (409), which proves the route reached it; the download edge has no such route (404 from its gateway).
        self.check(self.request(self.up, f"/v1/outbound/{obj}/cancel-scan", "POST", cookie=alice_up)["status"] == 409 and
                   self.request(self.down, f"/v1/outbound/{obj}/cancel-scan", "POST", cookie=alice_down)["status"] == 404,
                   "the stop-scan route reaches the core at the upload edge and is absent at the download edge")

    def run(self):
        self.wait_keycloak()
        self.wait_ready()
        probe = self.request("green", "/v1/auth/sso/login?probe=1")
        self.check(probe["status"] == 200 and probe["json"] == {"sso": True} and "Location" not in probe["headers"],
                   "SSO availability probe answers without starting a sign-in")
        self.check(self.sso_login("green", "qa-alice", "intentionally-incorrect") is None,
                   "Keycloak rejects an incorrect password and no SFSS session is issued")
        # SSO 部署里没有账号口令登录这条路：对没有本地口令的账号不校验口令，直接 403 sso_required（不是 401）。
        for zone in ("green", "admin"):
            refused = self.request(zone, "/v1/auth/login", "POST", {"username":"qa-alice", "password": self.accounts["qa-alice"]})
            self.check(refused["status"] == 403 and refused["json"].get("code") == "sso_required",
                       f"no password sign-in path at the {zone} entrance: SSO accounts are told to use Keycloak (sso_required)")
        # 会话绑定入口：每个账号在每个用到的门户各登录一次。上传人与审批人在绿区、红区门户都有会话——两条链路共用这几
        # 次登录（每条链路的上传区、下载区正好相反）。
        for zone in ("green", "red"):
            self.login(zone, UPLOADER)
            self.login(zone, APPROVER)
        admin = self.login("admin", "qa-admin")
        # 夹具容器经容器端口 8443 登录；--keep 保留实例后，人在浏览器里经宿主机发布的端口访问。核心按浏览器带来的
        # Host（含端口）生成回调地址，所以身份服务的客户端两边的回调地址都要登记，否则经发布端口登录会被拒绝
        # （Invalid parameter: redirect_uri）。
        client = json.loads((self.root / "keycloak/realm.json").read_text())["clients"][0]
        values = dict(line.split("=", 1) for line in (self.root / "answers.env").read_text().splitlines()
                      if line and not line.startswith("#"))
        self.check(all(callback in client["redirectUris"] for zone in ZONES
                       for callback in (f"https://{self.hosts[zone]}:8443/v1/auth/sso/callback",
                                         f"https://{self.hosts[zone]}:{values[zone.upper() + '_PORT']}/v1/auth/sso/callback")),
                   "the identity provider admits the portal callbacks of the container port and of the host-published ports")
        self.check(self.request("admin", "/v1/admin/network-policy", cookie=admin)["status"] == 200,
                   f"bootstrap administrator signs in through Keycloak SSO and manages {self.direction['mode']} policy")
        # 上传来源白名单：每条链路一个键，值是夹具的全部上传来源网段（双向时两个数据区的网段都在里面）。
        self.check(self.request("admin", "/v1/admin/network-policy", "PUT",
                                {leg["upload_key"]: self.settings["upload_cidrs"] for leg in self.legs}, cookie=admin)["status"] == 200,
                   "synthetic isolated source policy provisioned for the "
                   + " and ".join(leg["upload_zone"] for leg in self.legs) + " network(s)")
        # 网络访问白名单（管理台与统一入口的来源网段）记录在数据库里：控制台只读，没有写入接口；只能在主机上用命令修改。
        policy = self.request("admin", "/v1/admin/access-policy", cookie=admin)
        shown = policy["json"]
        self.check(policy["status"] == 200 and shown.get("recorded") is True and
                   shown.get("management_source_cidrs") == self.settings["management_cidrs"],
                   "console shows the access policy as recorded in the database by deploy")
        self.check(self.request("admin", "/v1/admin/access-policy", "PUT", {"management_source_cidrs": ["0.0.0.0/0"]},
                                cookie=admin)["status"] in (404, 405) and
                   self.request("admin", "/v1/admin/access-policy", cookie=admin)["json"].get("management_source_cidrs")
                   == self.settings["management_cidrs"],
                   "console cannot write the access policy: no write route and the record is unchanged")
        alice_green = self.cookies[("green", UPLOADER)]
        self.check(self.request("green", "/v1/admin/access-policy", cookie=alice_green)["status"] == 404,
                   "access policy route absent at the green edge")
        self.landing_checks()
        if any(not leg["inbound"] for leg in self.legs):
            self.approval_configuration(admin)
        data = b"Synthetic SFSS production mode multipart QA\n" * 75000
        self.digest = hashlib.sha256(data).hexdigest()
        self.check(self.request("green", "/v1/admin/network-policy", cookie=alice_green)["status"] == 404,
                   "admin metadata route absent at the green edge")
        self.check(self.request("green", "/health", hostname=self.hosts["admin"])["status"] == 403,
                   "admin gateway source CIDR rejects a green zone client")
        released = {}                                   # leg name -> the clean transfer's id, for the checks after the core restart
        for leg in self.legs:
            self.use_leg(leg)
            alice_up, alice_down = self.cookies[(self.up, UPLOADER)], self.cookies[(self.down, UPLOADER)]
            bob_up, bob_down = self.cookies[(self.up, APPROVER)], self.cookies[(self.down, APPROVER)]
            args = {"direction": leg["flow"], "filename": "csrf.txt", "total_size": 1}
            self.check(self.request(self.up, "/v1/uploads", "POST", args, cookie=alice_up, csrf=False)["status"] == 403,
                       f"{leg['flow']}: cookie mutation without CSRF header denied")
            obj = self.upload(data, "clean.txt", alice_up, purpose=None if self.inbound else PURPOSE)
            (self.inbound_transfer if self.inbound else self.outbound_transfer)(obj, alice_up, alice_down, bob_up, bob_down)
            released[leg["flow"]] = obj
            self.check(self.request(self.down, "/v1/me", cookie=alice_up)["status"] == 401,
                       f"{self.up} session replay at the {self.down} entrance denied")
            self.check(self.request(self.up, f"/v1/objects/{obj}/download", cookie=alice_up)["status"] == 404,
                       f"{'download' if self.inbound else 'inbound download'} route absent at the {self.up} edge")
            if len(self.legs) == 1:
                self.check(self.request(self.down, "/v1/uploads", "POST", args, cookie=alice_down)["status"] == 404,
                           f"upload route absent at the {self.down} edge")
            corrupt = self.request(self.up, "/v1/uploads", "POST", args, cookie=alice_up)["json"]["id"]
            self.check(self.request(self.up, f"/v1/uploads/{corrupt}/parts/1", "PUT", raw=(b"x", "0"*64), cookie=alice_up)["status"] == 422,
                       "corrupted multipart SHA256 rejected")
            session = self.request(self.up, f"/v1/uploads/{corrupt}", cookie=alice_up)
            self.check(session["status"] == 200 and session["json"].get("received_bytes") == 0,
                       "rejected part is not acknowledged or stored as received")
            eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
            infected = self.upload(eicar, "eicar.txt", alice_up)
            self.check(self.wait_state(infected, alice_up).get("state") == self.rejected, f"EICAR {self.rejected} by real ClamAV")
            self.check(self.request(self.down, f"{self.route}/{infected}/download", cookie=alice_down)["status"] == 409,
                       f"EICAR has no {self.down} download")
            yara_object = self.upload(b"SFSS-SYNTHETIC-YARA-PROBE", "yara.txt", alice_up)
            self.check(self.wait_state(yara_object, alice_up).get("state") == self.rejected, "reviewed QA YARA rule rejects its marker")
            self.check(self.request(self.down, f"{self.route}/{yara_object}/download", cookie=alice_down)["status"] == 409,
                       f"YARA match has no {self.down} download")
            if not self.inbound:
                # What the later stages expect to find: approval_workflow.py checks the console's request list against it.
                (self.root / "flow-result.json").write_text(json.dumps({"transfer": obj, "sha256": self.digest, "uploader": UPLOADER,
                                                                        "approver": APPROVER, "state": "released_to_green"}))
        if len(self.legs) == 2:
            # Only a bidirectional deployment has an upload route at both data edges. Which zone may submit which
            # direction is the core's rule, judged from the zone capability — not a gateway's 404.
            for zone, direction_name in (("green", "outbound"), ("red", "inbound")):
                refused = self.request(zone, "/v1/uploads", "POST",
                                       {"direction": direction_name, "filename": "wrong-way.txt", "total_size": 1},
                                       cookie=self.cookies[(zone, UPLOADER)])
                self.check(refused["status"] == 403,
                           f"the {zone} zone cannot start an {direction_name} upload: refused by the core, not by a missing route (403)")
        subprocess.run(self.cmd + ["restart", "core"], check=True, stdout=subprocess.DEVNULL)
        self.wait_ready()
        for leg in self.legs:
            self.use_leg(leg)
            result = self.request(self.down, f"{self.route}/{released[leg['flow']]}/download", cookie=self.cookies[(self.down, UPLOADER)])
            self.check(result["status"] == 200 and hashlib.sha256(result["payload"]).hexdigest() == self.digest,
                       f"released {self.word} and SSO cookie survive a core restart")
        print(f"ALL {self.count} CHECKS PASSED: Keycloak SSO over HTTPS + landing entry + production settings + real ClamAV"
              + ("" if all(leg["inbound"] for leg in self.legs) else " + in-platform approval workflow")
              + (" + both directions on one core" if len(self.legs) == 2 else "") + "; "
              "S3 storage and the target enterprise identity provider are not exercised.")

if __name__ == "__main__":
    Smoke(*sys.argv[1:]).run()
