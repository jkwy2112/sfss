"""Exercise production cookie/CSRF, gateway TLS, actual LDAP and ClamAV flow."""
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time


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
        request = {"url": f"https://{hostname or zone+'-in.sfss.example.internal'}:8443{path}",
                   "method": method, "headers": headers, "body": base64.b64encode(raw or b"").decode()}
        result = subprocess.run(self.cmd + ["exec", "-T", "qa-"+zone, "python3", "/qa/client.py"],
                                input=json.dumps(request), text=True, capture_output=True)
        if result.returncode:
            raise RuntimeError(f"{zone} HTTPS transport failed: {result.stderr[-800:]}")
        result = json.loads(result.stdout)
        result["payload"] = base64.b64decode(result["body"])
        try:
            result["json"] = json.loads(result["payload"])
        except ValueError:
            result["json"] = {}
        return result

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

    def login(self, zone, user):
        response = self.request(zone, "/v1/auth/login", "POST",
                                {"username": user, "password": self.accounts[user]})
        value = response["headers"].get("Set-Cookie", "")
        self.check(response["status"] == 200 and response["json"].get("session_transport") == "cookie"
                   and "token" not in response["json"] and response["json"].get("session_zone") == zone
                   and all(x in value for x in ("__Host-sfss_session=", "Secure", "HttpOnly", "SameSite=Strict", "Path=/")),
                   f"{zone} real LDAP login returns production secure HttpOnly entrance-bound cookie")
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
        self.wait_ready()
        wrong = self.request("green", "/v1/auth/login", "POST", {"username":"qa-alice", "password":"intentionally-incorrect"})
        self.check(wrong["status"] == 401, "actual LDAP directory rejects incorrect password")
        alice_green = self.login("green", "qa-alice")
        alice_red = self.login("red", "qa-alice")
        bob_red = self.login("red", "qa-bob")
        admin = self.login("admin", "qa-admin")
        self.check(self.request("admin", "/v1/admin/network-policy", cookie=admin)["status"] == 200,
                   "LDAP bootstrap administrator manages inbound policy")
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
                   "same LDAP user downloads released object with matching SHA256")
        self.check(self.request("red", f"/v1/objects/{obj}/download", cookie=bob_red)["status"] == 404,
                   "different LDAP user receives 404 for private object")
        self.check(self.request("red", "/v1/me", cookie=alice_green)["status"] == 401,
                   "green session replay at red entrance denied")
        self.check(self.request("green", f"/v1/objects/{obj}/download", cookie=alice_green)["status"] == 404,
                   "download route absent at green edge")
        self.check(self.request("red", "/v1/uploads", "POST", args, cookie=alice_red)["status"] == 404,
                   "upload route absent at red edge")
        self.check(self.request("green", "/v1/admin/network-policy", cookie=alice_green)["status"] == 404,
                   "admin metadata route absent at green edge")
        self.check(self.request("green", "/health", hostname="admin-in.sfss.example.internal")["status"] == 403,
                   "admin gateway source CIDR rejects green zone client")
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
                   "released object and cookie survive core restart")
        print(f"ALL {self.count} CHECKS PASSED: synthetic LDAP TLS + production settings + real ClamAV; target AD remains untested.")


if __name__ == "__main__":
    Smoke(*sys.argv[1:]).run()
