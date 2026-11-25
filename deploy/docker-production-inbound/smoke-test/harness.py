"""One-command isolated production-mode Docker QA; no deployment path fallback.

Identity comes from the fixture's own Keycloak: prepare() renders the sfss realm with a
confidential client, the harness adds the three fixture accounts to it, and flow.py signs
in through the real authorization-code flow. No synthetic LDAP directory is involved.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile

from prepare import prepare

ZONES = ("green", "red", "admin")


def run(args, **kwargs):
    return subprocess.run([str(x) for x in args], check=True, **kwargs)


def capture(args):
    return run(args, capture_output=True, text=True).stdout.strip()


def available_subnets():
    ids = capture(["docker", "network", "ls", "-q"]).splitlines()
    existing = json.loads(capture(["docker", "network", "inspect", *ids])) if ids else []
    used = [ipaddress.ip_network(config["Subnet"]) for row in existing
            for config in ((row.get("IPAM") or {}).get("Config") or []) if config.get("Subnet")]
    for _ in range(100):
        second = 50 + secrets.randbelow(180)
        octet = 10 + secrets.randbelow(230)
        nets = [ipaddress.ip_network(f"10.{second}.{octet+i}.0/24") for i in range(6)]
        if not any(net.overlaps(other) for net in nets for other in used if net.version == other.version):
            return [str(net) for net in nets]
    raise RuntimeError("No isolated QA subnet range available")


def ports(count):
    sockets = [socket.socket() for _ in range(count)]
    try:
        for item in sockets:
            item.bind(("127.0.0.1", 0))
        return [item.getsockname()[1] for item in sockets]
    finally:
        for item in sockets:
            item.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keep", action="store_true", help="keep only this synthetic fixture for interactive QA")
    parser.add_argument("--keep-on-failure", action="store_true", help="retain an isolated failed fixture for diagnosis")
    parser.add_argument("--python-image", help="explicit versioned image source override")
    parser.add_argument("--nginx-image", help="explicit versioned image source override")
    parser.add_argument("--clamav-image", help="explicit versioned image source override")
    parser.add_argument("--sso-image", help="explicit versioned Keycloak image source override")
    parser.add_argument("--offline-images", action="store_true", help="use already cached digest-bearing base images")
    args = parser.parse_args()
    package = Path(__file__).resolve().parent.parent
    fixture = Path(tempfile.mkdtemp(prefix="sfss-production-qa-"))
    project = "sfss-prod-qa-" + secrets.token_hex(5)
    compose = package / "compose.yaml"
    override = fixture / "qa-compose.json"
    env = fixture / "answers.env"
    dc = None
    success = False
    print(f"Synthetic production-mode QA project {project}; private temporary fixture {fixture}", flush=True)
    try:
        gateway, scanner, identity, green, red, mgmt = available_subnets()
        prepare(fixture)
        accounts = json.loads((fixture / "credentials.json").read_text())
        accounts["keycloak-admin"] = secrets.token_urlsafe(32)        # 夹具 Keycloak 的管理控制台口令
        credentials = fixture / "credentials.json"                      # prepare() 将其置为只读
        credentials.chmod(0o600)
        credentials.write_text(json.dumps(accounts))
        credentials.chmod(0o400)
        (fixture / "qa.yar").write_text('rule Synthetic_QA_Marker { strings: $marker="SFSS-SYNTHETIC-YARA-PROBE" condition: $marker }\n')
        green_port, red_port, admin_port, keycloak_port = ports(4)
        host_cidr = str(ipaddress.ip_network(gateway).network_address + 1) + "/32"
        values = {}
        for line in (package / "answers.env.example").read_text().splitlines():
            if line and not line.startswith("#"):
                key, value = line.split("=", 1)
                values[key] = value
        callback = "https://{zone}-in.sfss.example.internal/v1/auth/sso/callback"
        values.update({"COMPOSE_PROJECT_NAME": project, "HOST_STATE_DIR":str(fixture / "state"),
            "HOST_SECRETS_DIR":str(fixture / "deployment-secrets"), "HOST_TLS_DIR":str(fixture / "tls"),
            "SFSS_RELEASE_ID":"synthetic-isolated-docker-qa",
            "SFSS_BOOTSTRAP_ADMINS":"qa-admin", "SFSS_YARA_RULES":str(fixture / "qa.yar"),
            "SFSS_MIN_FREE_BYTES":"1073741824", "SFSS_MULTIPART_CHUNK_BYTES":"1048576",
            "SFSS_ADMIN_SOURCE_CIDRS":",".join([mgmt, host_cidr, "127.0.0.1/32"]),
            "BIND_ADDRESS":"127.0.0.1", "GREEN_PORT":str(green_port), "RED_PORT":str(red_port), "ADMIN_PORT":str(admin_port),
            # 夹具自带的 Keycloak：对内 keycloak:8080（隔离身份网络），对外只发布到本机回环的空闲端口
            "KEYCLOAK_HOST_PORT":str(keycloak_port), "SSO_ADMIN_PASSWORD":accounts["keycloak-admin"],
            "SFSS_SSO_ISSUER_URL":"http://keycloak:8080/realms/sfss", "SFSS_SSO_ALLOW_INSECURE_ENDPOINT":"true",
            "SFSS_SSO_REDIRECT_URIS":",".join(callback.format(zone=zone) for zone in ZONES),
            "GATEWAY_SUBNET":gateway, "SCANNER_SUBNET":scanner, "IDENTITY_SUBNET":identity})
        for cli, key in ((args.python_image,"PYTHON_IMAGE_SOURCE"),(args.nginx_image,"NGINX_IMAGE_SOURCE"),
                         (args.clamav_image,"CLAMAV_IMAGE_SOURCE"),(args.sso_image,"SSO_IMAGE_SOURCE")):
            if cli:
                values[key] = cli
        env.write_text("".join(f"{key}={value}\n" for key,value in values.items()))
        env.chmod(0o600)
        (fixture / "qa.json").write_text(json.dumps({"upload_cidrs":[green,host_cidr,"127.0.0.1/32"],
                                                     "keycloak_port":keycloak_port}))
        manager = [str(package / "manage.sh"), "--env", str(env)]
        for command in ("lock-images", "lock-sso", "prepare", "build"):
            print(f"QA manager: {command}", flush=True)
            run(manager + [command] + (["--offline-images"] if args.offline_images and command in ("lock-images", "lock-sso") else []))
        # prepare() renders the realm with its client; the fixture accounts are added before Keycloak imports it.
        # Profiles are complete so that Keycloak does not interrupt the first sign-in with a profile update.
        realm_path = fixture / "state/config/keycloak-realm.json"
        realm = json.loads(realm_path.read_text())
        realm["users"] = [{"username": name, "enabled": True, "emailVerified": True, "firstName": name, "lastName": "QA",
                           "email": f"{name}@sfss.example.invalid",
                           "credentials": [{"type": "password", "value": password, "temporary": False}]}
                          for name, password in accounts.items() if name != "keycloak-admin"]
        realm_path.chmod(0o600)
        realm_path.write_text(json.dumps(realm, indent=2) + "\n")
        realm_path.chmod(0o444)
        lock = json.loads((fixture / "state/config/images.lock.json").read_text())
        compose_env = fixture / "state/config/compose.env"
        dc = ["docker","compose","--env-file",str(compose_env),"-p",project,"-f",str(compose)]
        run(manager + ["initialize"])
        services = {}
        for zone in ZONES:
            network = "qa_" + ("mgmt" if zone=="admin" else zone)
            subnet = {"green":green,"red":red,"admin":mgmt}[zone]
            gateway_ip = str(ipaddress.ip_network(subnet).network_address + 10)
            services[zone] = {"networks":{"gateway":{},network:{"aliases":[f"{zone}-in.sfss.example.internal"],
                                                                  "ipv4_address":gateway_ip}}}
            # 客户端容器同时接入隔离身份网络：SSO 流程要像浏览器一样访问 Keycloak
            services["qa-"+zone] = {"image":lock["PYTHON_IMAGE"],"entrypoint":["python3","-c","import time; time.sleep(86400)"],
                "user":"10001:10001","read_only":True,"cap_drop":["ALL"],"security_opt":["no-new-privileges:true"],
                "volumes":[f"{package}/smoke-test/client.py:/qa/client.py:ro",f"{fixture}/tls/clients/edge-ca.pem:/qa/edge-ca.pem:ro"],
                "extra_hosts":[f"{zone}-in.sfss.example.internal:{gateway_ip}"], "networks":[network,"identity"]}
        admin_green_ip = str(ipaddress.ip_network(green).network_address + 11)
        services["admin"]["networks"]["qa_green"] = {"aliases":["admin-in.sfss.example.internal"],
                                                           "ipv4_address":admin_green_ip}
        services["qa-green"]["extra_hosts"].append("admin-in.sfss.example.internal:" + admin_green_ip)
        override.write_text(json.dumps({"services":services,"networks":{
            "qa_green":{"internal":True,"ipam":{"config":[{"subnet":green}]}},
            "qa_red":{"internal":True,"ipam":{"config":[{"subnet":red}]}},
            "qa_mgmt":{"internal":True,"ipam":{"config":[{"subnet":mgmt}]}}}},indent=2))
        dc = ["docker","compose","--env-file",str(compose_env),"-p",project,"-f",str(compose),"-f",str(override)]
        run(manager + ["preflight"])
        run(dc+["up","-d"])
        run([sys.executable, package / "smoke-test/flow.py",fixture,project,compose,override,compose_env])
        run([sys.executable, package / "smoke-test/operations.py",fixture,project,compose,override,compose_env])
        success = True
        if args.keep:
            print(f"Fixture kept: {fixture}\nTemporary test CA (expires in 2 days): {fixture}/tls/clients/edge-ca.pem\n"
                  f"Private credentials: {fixture}/credentials.json (qa-admin, qa-alice, qa-bob, keycloak-admin)\n"
                  f"Keycloak admin console: http://127.0.0.1:{keycloak_port}/console (admin / keycloak-admin)\n"
                  "Map each distinct hostname to 127.0.0.1 in your workstation hosts file:\n"
                  f"https://green-in.sfss.example.internal:{green_port}/green\n"
                  f"https://red-in.sfss.example.internal:{red_port}/red\n"
                  f"https://admin-in.sfss.example.internal:{admin_port}/admin\n"
                  "Use the distinct hostnames so host-only cookies remain separate. The target enterprise identity provider is not tested.\n"
                  f"Cleanup: docker compose --env-file {compose_env} -p {project} -f {compose} -f {override} down --volumes")
    except Exception:
        if dc:
            subprocess.run(dc + ["logs", "--no-color", "--tail", "60"], check=False)
        if args.keep_on_failure:
            print(f"Failed synthetic fixture retained for diagnosis: {fixture}", flush=True)
        raise
    finally:
        if not ((args.keep and success) or (args.keep_on_failure and not success)):
            if dc:
                subprocess.run(dc+["down","--volumes","--remove-orphans"], check=False)
            # Data belongs to UID10001. A short root Docker helper removes only
            # this newly created fixture; never an operator supplied path.
            if (fixture / "state/config/images.lock.json").exists():
                lock = json.loads((fixture / "state/config/images.lock.json").read_text())
                subprocess.run(["docker","run","--rm","--network","none","--user","0:0","--entrypoint","python3",
                    "-v",f"{fixture}:/fixture",lock["PYTHON_IMAGE"],"-c",
                    "import shutil; from pathlib import Path; [shutil.rmtree(p) if p.is_dir() and not p.is_symlink() else p.unlink() for p in Path('/fixture').iterdir()]"],check=False)
            shutil.rmtree(fixture, ignore_errors=True)
            print("This QA project's containers and temporary generated credentials/data removed.", flush=True)


if __name__ == "__main__":
    main()
