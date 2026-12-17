"""One-command isolated production-mode Docker QA; no deployment path fallback.

The fixture uses the same integration an operator would: SFSS is configured against an
identity provider that is NOT part of the deployment. That provider is a throwaway Keycloak
started by the harness as a fixture service, serving HTTPS with a certificate from the
fixture's own CA (standing in for an enterprise CA; the core trusts it through its sealed
trust bundle). The client secret is handed to the deployment as a private file. The strict
landing entry routes visitors by source network. S3 storage is not part of this fixture.

The same stages run for every deployment direction (``--direction inbound`` by default, ``outbound``, or
``bidirectional``: one core carrying both): every name that differs lives in direction.py, and each stage takes it
from the fixture. A bidirectional fixture carries both legs, so the stages run their transfer checks once per leg.
"""
import argparse
import http.client
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time

from direction import LANDING_HOST, MODES, VARIABLE, ZONES, legs, profile
from prepare import prepare

KEYCLOAK_SOURCE = "quay.io/keycloak/keycloak:26.0"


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
        nets = [ipaddress.ip_network(f"10.{second}.{octet+i}.0/24") for i in range(7)]
        if not any(net.overlaps(other) for net in nets for other in used if net.version == other.version):
            return [str(net) for net in nets]
    raise RuntimeError("No isolated QA subnet range available")


def ports(count):
    """Docker Desktop 无法转发 Windows 保留端口段里的端口（多在 49152 以上）；只在 20000–40000 之间挑选。"""
    chosen = []
    attempts = 0
    while len(chosen) < count:
        attempts += 1
        if attempts > 500:
            raise RuntimeError("Not enough free host ports between 20000 and 40000")
        candidate = 20000 + secrets.randbelow(20000)
        if candidate in chosen:
            continue
        with socket.socket() as probe:
            if probe.connect_ex(("127.0.0.1", candidate)) == 0:
                continue                      # 已被占用
        chosen.append(candidate)
    return chosen


def wait_ready(fixture, admin_port, hostname):
    """等核心就绪：从宿主机经发布端口访问管理门户的 /ready。跳过身份服务时没有流程脚本替我们等。"""
    context = ssl.create_default_context(cafile=str(fixture / "tls/clients/edge-ca.pem"))
    deadline = time.monotonic() + 480
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", admin_port), timeout=10) as raw:
                with context.wrap_socket(raw, server_hostname=hostname) as conn:
                    conn.sendall(f"GET /ready HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n".encode())
                    response = http.client.HTTPResponse(conn)
                    response.begin()
                    response.read()
                    if response.status == 200:
                        return
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(3)
    raise RuntimeError("the core did not report ready through the admin portal")


def identity_provider(package, fixture, project, accounts, callbacks, offline, hostname):
    """构建并配置一次性的 Keycloak（独立于部署）：固定上游镜像摘要、预构建、写入带 SFSS 客户端的 realm。"""
    image = f"sfss-smoke-keycloak:{project}"       # 与 main() 的 keycloak_image 一致；拆分部署包时丢了这一定义，冒烟曾因此起不来
    if not offline:
        run(["docker", "pull", KEYCLOAK_SOURCE])
    document = json.loads(capture(["docker", "image", "inspect", KEYCLOAK_SOURCE]))[0]
    repository = KEYCLOAK_SOURCE.rsplit(":", 1)[0]
    digest = next((item for item in document.get("RepoDigests", []) if item.split("@", 1)[0] == repository), None)
    if not digest:
        raise RuntimeError("the Keycloak image has no registry digest; pull it explicitly")
    with tempfile.TemporaryDirectory(prefix="sfss-smoke-keycloak-") as context:
        run(["docker", "build", "--build-arg", f"KEYCLOAK_IMAGE={digest}", "-t", image,
             "-f", package / "smoke-test/Dockerfile.keycloak", context])
    client_secret = secrets.token_hex(32)
    realm = {"realm": "sfss", "enabled": True, "sslRequired": "all",
             "clients": [{"clientId": "sfss-web", "enabled": True, "protocol": "openid-connect",
                          "publicClient": False, "secret": client_secret, "redirectUris": callbacks,
                          "standardFlowEnabled": True, "directAccessGrantsEnabled": False,
                          "attributes": {"pkce.code.challenge.method": "S256"}}],
             # 资料齐全，避免 Keycloak 在首次登录时要求补充个人信息
             "users": [{"username": name, "enabled": True, "emailVerified": True, "firstName": name, "lastName": "QA",
                        "email": f"{name}@sfss.example.invalid",
                        "credentials": [{"type": "password", "value": password, "temporary": False}]}
                       for name, password in accounts.items() if name != "keycloak-admin"]}
    directory = fixture / "keycloak"
    directory.mkdir(mode=0o700)
    (directory / "realm.json").write_text(json.dumps(realm, indent=2) + "\n")
    (directory / "realm.json").chmod(0o444)              # Keycloak 以 UID 1000 读取
    secret_file = fixture / "sso-client-secret"
    secret_file.write_text(client_secret + "\n")
    secret_file.chmod(0o600)
    return image, client_secret


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keep", action="store_true", help="keep only this synthetic fixture for interactive QA")
    parser.add_argument("--keep-on-failure", action="store_true", help="retain an isolated failed fixture for diagnosis")
    parser.add_argument("--python-image", help="explicit versioned image source override")
    parser.add_argument("--nginx-image", help="explicit versioned image source override")
    parser.add_argument("--clamav-image", help="explicit versioned image source override")
    parser.add_argument("--offline-images", action="store_true", help="use already cached digest-bearing images")
    parser.add_argument("--skip-identity", action="store_true",
                        help="skip the throwaway identity provider and the SSO flow; exercise deployment, offline operations and the access policy only")
    parser.add_argument("--direction", choices=MODES, default="inbound",
                        help="deployment direction of the fixture: inbound (green uploads, red downloads), "
                             "outbound (red uploads, in-platform approval, green downloads) or bidirectional (both on one core)")
    args = parser.parse_args()
    direction = profile(args.direction)
    hosts, keycloak_host = direction["portal_hosts"], direction["keycloak_host"]
    os.environ[VARIABLE] = direction["mode"]          # the stage processes inherit it; the fixture records it in qa.json
    package = Path(__file__).resolve().parent.parent
    fixture = Path(tempfile.mkdtemp(prefix="sfss-production-qa-"))
    project = "sfss-prod-qa-" + secrets.token_hex(5)
    keycloak_image = f"sfss-smoke-keycloak:{project}"
    compose = package / "compose.yaml"
    override = fixture / "qa-compose.json"
    env = fixture / "answers.env"
    dc = None
    success = False
    print(f"Synthetic production-mode QA project {project}; private temporary fixture {fixture}", flush=True)
    try:
        gateway, scanner, identity, green, red, mgmt, entry = available_subnets()
        prepare(fixture, direction)
        address = lambda subnet, offset: str(ipaddress.ip_network(subnet).network_address + offset)
        # 夹具客户端在入口网络上有固定地址：统一入口必须把它们分别认成各自网络的访客。
        landing_clients = {"green": address(entry, 21), "red": address(entry, 22), "admin": address(entry, 23)}
        accounts = json.loads((fixture / "credentials.json").read_text())
        accounts["keycloak-admin"] = secrets.token_urlsafe(32)        # 夹具 Keycloak 的管理控制台口令
        credentials = fixture / "credentials.json"                      # prepare() 将其置为只读
        credentials.chmod(0o600)
        credentials.write_text(json.dumps(accounts))
        credentials.chmod(0o400)
        (fixture / "qa.yar").write_text('rule Synthetic_QA_Marker { strings: $marker="SFSS-SYNTHETIC-YARA-PROBE" condition: $marker }\n')
        green_port, red_port, admin_port, landing_port = ports(4)
        host_ports = {"green": green_port, "red": red_port, "admin": admin_port}
        host_cidr = address(gateway, 1) + "/32"
        # 每个门户的页面在它自己域名加端口的根路径上。
        portal = {zone: f"https://{hosts[zone]}:{host_ports[zone]}" for zone in ZONES}
        # 夹具容器在内部网络上直连容器的 8443 端口，冒烟的登录流程走这一边；--keep 保留实例后，人在浏览器里经
        # 宿主机发布的端口访问。核心按浏览器带来的 Host（含端口）生成回调地址，所以两边的回调地址都要登记：
        # 只登记 8443 时，经发布端口登录会被 Keycloak 以 “Invalid parameter: redirect_uri” 拒绝。
        published = {"green": green_port, "red": red_port, "admin": admin_port}
        callbacks = [f"https://{hosts[zone]}:{port}/v1/auth/sso/callback"
                     for zone in ZONES for port in (8443, published[zone])]
        if args.skip_identity:
            # --skip-identity：不构建、不启动一次性的身份服务，也不跑单点登录流程。对接设置仍按生产方式书写
            # （issuer、回调地址、客户端密钥文件），只验证部署、离线操作与访问白名单命令。
            secret_file = fixture / "sso-client-secret"
            secret_file.write_text(secrets.token_hex(32) + "\n")
            secret_file.chmod(0o600)
        else:
            print("QA identity provider: building the throwaway Keycloak", flush=True)
            keycloak_image, client_secret = identity_provider(package, fixture, project, accounts, callbacks, args.offline_images,
                                                              keycloak_host)
        # 管理来源网段：管理网段、宿主机、回环地址，以及统一入口网络上的夹具管理客户端。
        management = [mgmt, host_cidr, "127.0.0.1/32", landing_clients["admin"] + "/32"]
        values = {}
        for line in (package / "answers.env.example").read_text().splitlines():
            if line and not line.startswith("#"):
                key, value = line.split("=", 1)
                values[key] = value
        values.update({"COMPOSE_PROJECT_NAME": project, "HOST_STATE_DIR":str(fixture / "state"),
            "HOST_SECRETS_DIR":str(fixture / "deployment-secrets"), "HOST_TLS_DIR":str(fixture / "tls"),
            "SFSS_RELEASE_ID":"synthetic-isolated-docker-qa",
            "SFSS_BOOTSTRAP_ADMINS":"qa-admin", "SFSS_YARA_RULES":str(fixture / "qa.yar"),
            "SFSS_MIN_FREE_BYTES":"1073741824", "SFSS_MULTIPART_CHUNK_BYTES":"1048576",
            "SFSS_ADMIN_SOURCE_CIDRS":",".join(management),
            "BIND_ADDRESS":"127.0.0.1", "GREEN_PORT":str(green_port), "RED_PORT":str(red_port), "ADMIN_PORT":str(admin_port),
            "GREEN_HOSTNAME":hosts["green"], "RED_HOSTNAME":hosts["red"], "ADMIN_HOSTNAME":hosts["admin"],
            # 与生产相同的对接方式：独立身份源的 issuer、精确回调、客户端密钥文件、企业 CA 信任包。
            "SFSS_SSO_ISSUER_URL":f"https://{keycloak_host}:8443/realms/sfss",
            "SFSS_SSO_CLIENT_SECRET_SOURCE":str(fixture / "sso-client-secret"),
            "SFSS_SSO_REDIRECT_URIS":",".join(callbacks),
            "TRUSTED_CA_FILE":str(fixture / "tls/clients/edge-ca.pem"),
            "LANDING_DOMAIN":LANDING_HOST, "LANDING_PORT":str(landing_port),
            "LANDING_GREEN_CIDRS":landing_clients["green"] + "/32", "LANDING_RED_CIDRS":landing_clients["red"] + "/32",
            "LANDING_GREEN_URL":portal["green"], "LANDING_RED_URL":portal["red"], "LANDING_ADMIN_URL":portal["admin"],
            "GATEWAY_SUBNET":gateway, "SCANNER_SUBNET":scanner, "IDENTITY_SUBNET":identity, "LANDING_SUBNET":entry})
        # The kit renders by the direction in the answers file. The inbound example carries no such line (inbound is its
        # default, and an inbound fixture stays exactly as it was); an outbound fixture states it, as the operator does.
        if direction["mode"] != "inbound":
            values["SFSS_DEPLOYMENT_MODE"] = direction["mode"]
        if direction["mode"] == "bidirectional":
            # One core for both directions is a trade the answers file must accept explicitly, exactly as in production.
            values["SFSS_ACCEPT_UNIFIED_FAULT_DOMAIN"] = "yes"
        for cli, key in ((args.python_image,"PYTHON_IMAGE_SOURCE"),(args.nginx_image,"NGINX_IMAGE_SOURCE"),
                         (args.clamav_image,"CLAMAV_IMAGE_SOURCE")):
            if cli:
                values[key] = cli
        env.write_text("".join(f"{key}={value}\n" for key,value in values.items()))
        env.chmod(0o600)
        subnets = {"green": green, "red": red, "admin": mgmt}
        # 门户访问来源白名单（access_policy.py）：夹具客户端在各自网络上的地址固定下来，门户名单里写的就是它们。
        portal_sources = {"green": address(green, 21), "red": address(red, 21)}
        # Uploads arrive from each leg's upload zone network; the host and loopback are admitted as well (release_upgrade.py
        # uploads through the published port when the SSO flow has not provisioned them). A bidirectional fixture admits
        # both data zones' networks: each leg's allowlist gets the whole list.
        upload_networks = [subnets[item["upload_zone"]] for item in legs(direction)]
        (fixture / "qa.json").write_text(json.dumps({"direction":direction["mode"],
                                                      "upload_cidrs":[*dict.fromkeys(upload_networks), host_cidr, "127.0.0.1/32"],
                                                      "management_cidrs":management, "portal_sources":portal_sources,
                                                      "landing_port":landing_port, "landing":portal}))
        manager = [str(package / "manage.sh"), "--env", str(env)]
        for command in ("lock-images", "prepare", "build"):
            print(f"QA manager: {command}", flush=True)
            run(manager + [command] + (["--offline-images"] if args.offline_images and command == "lock-images" else []))
        lock = json.loads((fixture / "state/config/images.lock.json").read_text())
        compose_env = fixture / "state/config/compose.env"
        run(manager + ["initialize"])
        services = {}
        # 管理网关额外接入绿区网络：用于验证它按来源网段拒绝绿区客户端。
        admin_green_ip = address(green, 11)
        for zone in ZONES:
            network = "qa_mgmt" if zone == "admin" else "qa_" + zone
            services[zone] = {"networks": {"gateway": {},
                                           network: {"aliases": [hosts[zone]],
                                                     "ipv4_address": address(subnets[zone], 10)}}}
            # 客户端容器同时接入隔离身份网络和入口网络：像浏览器一样访问身份源与统一入口。
            services["qa-" + zone] = {
                "image": lock["PYTHON_IMAGE"], "entrypoint": ["python3", "-c", "import time; time.sleep(86400)"],
                "user": "10001:10001", "read_only": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
                "volumes": [f"{package}/smoke-test/client.py:/qa/client.py:ro",
                            f"{fixture}/tls/clients/edge-ca.pem:/qa/edge-ca.pem:ro"],
                "extra_hosts": [f"{hosts['admin']}:{admin_green_ip}"] if zone == "green" else [],
                "networks": {network: {}, "identity": {}, "landing": {"ipv4_address": landing_clients[zone]}}}
        services["admin"]["networks"]["qa_green"] = {"aliases": [hosts["admin"]], "ipv4_address": admin_green_ip}
        # 两个数据区的网关互相接入对方的网络：门户名单不为空时，另一区的客户端必须被这个门户拒绝（access_policy.py）。
        for zone, other, offset in (("red", "green", 12), ("green", "red", 12)):
            services[zone]["networks"]["qa_" + other] = {"aliases": [hosts[zone]], "ipv4_address": address(subnets[other], offset)}
        for zone in ("green", "red"):
            services["qa-" + zone]["networks"]["qa_" + zone] = {"ipv4_address": portal_sources[zone]}
        services["landing"] = {"networks":{"landing":{"aliases":[LANDING_HOST],"ipv4_address":address(entry, 10)}}}
        if not args.skip_identity:
            # 一次性的身份源：独立于部署的服务，只接入身份网络；核心按 issuer 中的名称访问它。
            services["qa-keycloak"] = {
                "image": keycloak_image, "user": "1000", "read_only": True, "cap_drop": ["ALL"],
                "security_opt": ["no-new-privileges:true"], "pids_limit": 256, "mem_limit": "1g", "cpus": 1.0,
                "tmpfs": ["/tmp:rw,noexec,nosuid,size=128m,uid=1000,gid=0,mode=1777"],
                "environment": {"KC_BOOTSTRAP_ADMIN_USERNAME": "admin", "KC_BOOTSTRAP_ADMIN_PASSWORD": accounts["keycloak-admin"],
                                "KC_HOSTNAME": f"https://{keycloak_host}:8443", "KC_HOSTNAME_STRICT": "true",
                                "KC_HTTPS_CERTIFICATE_FILE": "/etc/sfss/tls/server.pem",
                                "KC_HTTPS_CERTIFICATE_KEY_FILE": "/etc/sfss/tls/server-key.pem", "KC_HTTPS_PORT": "8443"},
                "command": ["start", "--optimized", "--import-realm"],
                "volumes": [f"{fixture}/keycloak/realm.json:/opt/keycloak/data/import/realm.json:ro",
                            f"{fixture}/tls/fixture-keycloak:/etc/sfss/tls:ro", "qa-keycloak-data:/opt/keycloak/data"],
                "networks": {"identity": {"aliases": [keycloak_host]}}}
            if args.keep:
                services["qa-keycloak"]["ports"] = ["127.0.0.1:8443:8443"]
        override.write_text(json.dumps({"services":services, "volumes":({} if args.skip_identity else {"qa-keycloak-data":{}}), "networks":{
            "qa_green":{"internal":True,"ipam":{"config":[{"subnet":green}]}},
            "qa_red":{"internal":True,"ipam":{"config":[{"subnet":red}]}},
            "qa_mgmt":{"internal":True,"ipam":{"config":[{"subnet":mgmt}]}}}},indent=2))
        dc = ["docker","compose","--env-file",str(compose_env),"-p",project,"-f",str(compose),"-f",str(override)]
        run(manager + ["preflight"])
        run(dc+["up","-d"])
        if not args.skip_identity:
            run([sys.executable, package / "smoke-test/flow.py",fixture,project,compose,override,compose_env])
        else:
            wait_ready(fixture, admin_port, hosts["admin"])
            print("QA identity provider and SSO flow skipped (--skip-identity)", flush=True)
        run([sys.executable, package / "smoke-test/gateway_health.py",fixture,project,compose,override,compose_env])
        run([sys.executable, package / "smoke-test/operations.py",fixture,project,compose,override,compose_env])
        run([sys.executable, package / "smoke-test/access_policy.py",fixture,project,compose,override,compose_env])
        run([sys.executable, package / "smoke-test/approval_workflow.py",fixture,project,compose,override,compose_env])
        # 主机授权的病毒扫描开关要改应答文件并重新渲染，结束时把授权和访问白名单都恢复原样。
        run([sys.executable, package / "smoke-test/scanner_policy.py",fixture,project,compose,override,compose_env])
        # 最后跑：原地升级会换掉运行中的核心镜像（只换核心，数据保留），再验证一个起不来的核心能自动回退。
        # 升级之后的操作都得用新发布包自己的工具目录，所以没有步骤排在它后面；夹具最后运行的是冒烟自己造的发布包。
        run([sys.executable, package / "smoke-test/release_upgrade.py",fixture,project,compose,override,compose_env])
        success = True
        # release_upgrade.py 把运行中的核心换成了它自己从本源码造的发布包：之后要用那个发布包的工具目录。
        record = fixture / "release-upgrade.json"
        running = json.loads(record.read_text()).get("running") if record.exists() else None
        release_note = (f"Running release: {running['release']} (built by smoke-test/release_upgrade.py from this source); "
                        f"its kit: {running['kit']}/stack.sh\n" if running else "")
        if args.keep:
            print(f"Fixture kept: {fixture}\nTemporary test CA (expires in 2 days): {fixture}/tls/clients/edge-ca.pem\n"
                  f"Fixture identity provider image (remove with 'docker image rm' when done): {keycloak_image}\n"
                  f"Private credentials: {fixture}/credentials.json (qa-admin, qa-alice, qa-bob, keycloak-admin; these sign in through the identity provider)\n"
                  # 应急登录框只接受持有本地口令的本机管理员 admin；域账号（qa-admin 等）填进去会被拒绝并提示改用 SSO。
                  f"Local administrator for the emergency sign-in at the management console: admin, password in {fixture}/qa-admin-password (that file holds admin's password, not qa-admin's)\n"
                  "Map each hostname below to 127.0.0.1 in your workstation hosts file and import the test CA:\n"
                  f"  landing entry   https://{LANDING_HOST}:{landing_port}/\n"
                  f"  green portal    https://{hosts['green']}:{green_port}/\n"
                  f"  red portal      https://{hosts['red']}:{red_port}/\n"
                  f"  admin portal    https://{hosts['admin']}:{admin_port}/\n"
                  f"  identity source https://{keycloak_host}:8443/console (admin / see credentials.json)\n"
                  "Use the distinct hostnames so host-only cookies remain separate. S3 storage and the target enterprise "
                  f"identity provider are not part of this fixture.\n{release_note}"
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
            # 夹具自己构建的一次性 Keycloak 镜像约 700 MB，失败与成功都不保留。
            subprocess.run(["docker", "image", "rm", "-f", keycloak_image], check=False, capture_output=True)
            # release_upgrade.py 为两个 QA 发布包打的镜像标签（构建的、导出时加的）：按标签去掉，不按镜像 ID——
            # 更新器与基础镜像和已部署的发布包是同一个镜像，只是多了标签。容器停止后镜像随之删除；--keep 保留的
            # 实例还在用它，Docker 会拒绝删除，标签留着。
            if (fixture / "release-upgrade.json").exists():
                for tag in json.loads((fixture / "release-upgrade.json").read_text())["tags"]:
                    subprocess.run(["docker", "image", "rm", tag], check=False, capture_output=True)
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
