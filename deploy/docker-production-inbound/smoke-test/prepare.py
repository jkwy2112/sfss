"""Generate a private, temporary synthetic PKI and the accounts the fixture's Keycloak realm will hold.

The fixture's edge CA stands in for an enterprise CA: it signs every browser-facing certificate
(portals, landing entry, and the throwaway identity provider) and is handed to the deployment as
TRUSTED_CA_FILE. The identity provider's files live under tls/fixture-keycloak: they belong to the
test fixture, not to the deployment's own roles.

The names follow the deployment direction (direction.py): portal hostnames, the identity provider's
hostname and the blue ingress's internal name — the kit's blue_common_name of that direction, which
the zone gateways verify when they connect to the ingress.
"""
import json
from pathlib import Path
import secrets
import subprocess
import sys

from direction import LANDING_HOST, profile


def run(*args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def prepare(root, direction):
    hosts, keycloak_host, blue = direction["portal_hosts"], direction["keycloak_host"], direction["blue_common_name"]
    root = Path(root).resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    pki = root / "pki-work"
    pki.mkdir(mode=0o700)
    tls = root / "tls"
    tls.mkdir(mode=0o700)
    for name in ("blue", "green", "red", "admin", "landing", "clients", "fixture-keycloak"):
        (tls / name).mkdir(mode=0o755)
    for name in ("blue", "gateway", "edge"):
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "2",
            "-subj", f"/CN=SFSS-SYNTHETIC-QA-{name}/O=Synthetic isolated test",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", str(pki / f"{name}-key.pem"), "-out", str(pki / f"{name}-ca.pem"))
        (pki / f"{name}.index").write_text("")
        (pki / f"{name}.crlnumber").write_text("1000\n")
        conf = pki / f"{name}.cnf"
        conf.write_text(f"[ca]\ndefault_ca=defaults\n[defaults]\ndatabase={pki}/{name}.index\ncrlnumber={pki}/{name}.crlnumber\ncertificate={pki}/{name}-ca.pem\nprivate_key={pki}/{name}-key.pem\ndefault_md=sha256\ndefault_crl_days=2\n")
        run("openssl", "ca", "-config", str(conf), "-gencrl", "-out", str(pki / f"{name}-ca.crl.pem"))

    def copy(source, dest, private=False):
        dest.write_bytes(source.read_bytes())
        dest.chmod(0o400 if private else 0o444)

    def issue(ca, common, target, purpose, san=None, address=None):
        ext = pki / "extensions"
        ext.write_text("basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n"
                       f"extendedKeyUsage={purpose}\n" +
                       (f"subjectAltName=DNS:{san}" + (f",IP:{address}" if address else "") + "\n" if san else ""))
        csr = pki / "request.csr"
        run("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256", "-subj", f"/CN={common}",
            "-keyout", str(target.with_name(target.stem + "-key.pem")), "-out", str(csr))
        run("openssl", "x509", "-req", "-sha256", "-in", str(csr), "-CA", str(pki / f"{ca}-ca.pem"),
            "-CAkey", str(pki / f"{ca}-key.pem"), "-CAcreateserial", "-days", "2", "-extfile", str(ext), "-out", str(target))
        target.chmod(0o444)
        target.with_name(target.stem + "-key.pem").chmod(0o400)

    issue("blue", blue, tls / "blue/server.pem", "serverAuth", blue)
    copy(pki / "gateway-ca.pem", tls / "blue/client-ca.pem")
    copy(pki / "gateway-ca.crl.pem", tls / "blue/client-ca.crl.pem")
    for zone, hostname in hosts.items():
        issue("edge", hostname, tls / zone / "server.pem", "serverAuth", hostname)
        issue("gateway", f"sfss-{zone}-gateway", tls / zone / "client.pem", "clientAuth")
        copy(pki / "blue-ca.pem", tls / zone / "blue-ca.pem")
        copy(pki / "blue-ca.crl.pem", tls / zone / "blue-ca.crl.pem")
    issue("edge", LANDING_HOST, tls / "landing/server.pem", "serverAuth", LANDING_HOST)
    issue("edge", keycloak_host, tls / "fixture-keycloak/server.pem", "serverAuth", keycloak_host)
    # 一次性身份源以 UID 1000 运行，而夹具由普通用户创建：这把测试私钥对它可读（目录本身仅属主可进入）。
    (tls / "fixture-keycloak/server-key.pem").chmod(0o444)
    copy(pki / "edge-ca.pem", tls / "clients/edge-ca.pem")
    copy(pki / "blue-ca.pem", tls / "clients/blue-ca.pem")
    (root / "secrets").mkdir(mode=0o700)
    secret = root / "secrets/manifest-hmac"
    secret.write_text(secrets.token_hex(32) + "\n")
    secret.chmod(0o400)
    accounts = {name: secrets.token_urlsafe(32) for name in ("qa-admin", "qa-alice", "qa-bob")}
    credentials = root / "credentials.json"
    credentials.write_text(json.dumps(accounts))
    credentials.chmod(0o400)
    print(f"Synthetic isolated test PKI for the {direction['mode']} deployment (portals, landing entry, Keycloak) "
          "and 3 fixture accounts prepared; credentials remain in private files.")


if __name__ == "__main__":
    prepare(sys.argv[1], profile())          # run on its own: the direction comes from SFSS_SMOKE_DIRECTION
