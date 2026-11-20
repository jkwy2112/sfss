"""Generate private, temporary synthetic PKI and actual LDAP directory entries."""
import base64
import hashlib
import json
from pathlib import Path
import secrets
import subprocess
import sys


def run(*args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def prepare(root, ldap_address=None):
    root = Path(root).resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    pki = root / "pki-work"
    pki.mkdir(mode=0o700)
    tls = root / "tls"
    tls.mkdir(mode=0o700)
    for name in ("blue", "green", "red", "admin", "ldap", "clients"):
        (tls / name).mkdir(mode=0o755)
    for name in ("blue", "gateway", "edge", "ldap"):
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

    issue("blue", "blue-in-sfss.internal", tls / "blue/server.pem", "serverAuth", "blue-in-sfss.internal")
    copy(pki / "gateway-ca.pem", tls / "blue/client-ca.pem")
    copy(pki / "gateway-ca.crl.pem", tls / "blue/client-ca.crl.pem")
    for zone in ("green", "red", "admin"):
        name = f"{zone}-in.sfss.example.internal"
        issue("edge", name, tls / zone / "server.pem", "serverAuth", name)
        issue("gateway", f"sfss-{zone}-gateway", tls / zone / "client.pem", "clientAuth")
        copy(pki / "blue-ca.pem", tls / zone / "blue-ca.pem")
        copy(pki / "blue-ca.crl.pem", tls / zone / "blue-ca.crl.pem")
    issue("ldap", "synthetic-ldap", tls / "ldap/server.pem", "serverAuth", "synthetic-ldap", ldap_address)
    copy(pki / "ldap-ca.pem", tls / "ldap/ca.pem")
    copy(pki / "edge-ca.pem", tls / "clients/edge-ca.pem")
    copy(pki / "ldap-ca.pem", tls / "clients/ldap-ca.pem")
    copy(pki / "blue-ca.pem", tls / "clients/blue-ca.pem")
    (root / "secrets").mkdir(mode=0o700)
    secret = root / "secrets/manifest-hmac"
    secret.write_text(secrets.token_hex(32) + "\n")
    secret.chmod(0o400)
    accounts = {name: secrets.token_urlsafe(32) for name in ("qa-admin", "qa-alice", "qa-bob")}
    credentials = root / "credentials.json"
    credentials.write_text(json.dumps(accounts))
    credentials.chmod(0o400)
    fixture = root / "ldap-fixture"
    fixture.mkdir(mode=0o700)
    (fixture / "slapd.conf").write_text("""include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/inetorgperson.schema
pidfile /tmp/slapd.pid
argsfile /tmp/slapd.args
modulepath /usr/lib/ldap
moduleload back_mdb
TLSCertificateFile /tls/server.pem
TLSCertificateKeyFile /tls/server-key.pem
TLSCACertificateFile /tls/ca.pem
security simple_bind=128
database mdb
maxsize 10485760
suffix dc=synthetic,dc=invalid
directory /tmp/ldap-db
access to attrs=userPassword by self write by anonymous auth by * none
access to * by self read by * none
""")
    entries = ["dn: dc=synthetic,dc=invalid\nobjectClass: top\nobjectClass: domain\ndc: synthetic\n"]
    for name, password in accounts.items():
        salt = secrets.token_bytes(8)
        digest = base64.b64encode(hashlib.sha1(password.encode() + salt).digest() + salt).decode()
        entries.append(f"dn: uid={name},dc=synthetic,dc=invalid\nobjectClass: inetOrgPerson\nuid: {name}\ncn: {name}\nsn: QA\nuserPassword: {{SSHA}}{digest}\n")
    (fixture / "directory.ldif").write_text("\n".join(entries))
    for path in fixture.iterdir():
        path.chmod(0o400)
    print("Synthetic isolated test PKI and 3 LDAP entries prepared; credentials remain in private files.")


if __name__ == "__main__":
    prepare(sys.argv[1])
