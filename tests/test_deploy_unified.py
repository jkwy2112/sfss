"""docker-unified 渲染器测试：区域清单驱动、失败关闭、网关互隔离、零区域硬编码。"""
import importlib.util
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("unified_render", ROOT / "deploy/docker-unified/render.py")
RENDER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RENDER)

EXAMPLE = ROOT / "deploy/docker-unified/zones.env.example"
TEMPLATES = ROOT / "deploy/docker-unified/templates"
DEFAULT_ZONES = (
    {"id": "green", "kind": "data", "profile": "data-upload", "nic": "eth1",
     "subnet": "172.30.1.0/24", "address": "172.30.1.10", "cn": "sfss-green-gateway", "port": ""},
    {"id": "red", "kind": "data", "profile": "data-download", "nic": "eth2",
     "subnet": "172.30.2.0/24", "address": "172.30.2.10", "cn": "sfss-red-gateway", "port": ""},
    {"id": "admin", "kind": "management", "profile": "management", "nic": "eth3",
     "subnet": "172.30.3.0/24", "address": "172.30.3.10", "cn": "sfss-admin-gateway", "port": ""},
)


def manifest_text(zones=DEFAULT_ZONES, local=False, **global_overrides):
    globals_ = {"SFSS_BLUE_HOSTNAME": "blue-unified.sfss.internal",
                "SFSS_CORE_SOCKET": "/run/sfss/core.sock",
                "SFSS_CORE_DATA_DIR": "/srv/sfss",
                "SFSS_LOCAL_MODE": "true" if local else "false"}
    globals_.update(global_overrides)
    lines = ["SFSS_ZONES=" + " ".join(zone["id"] for zone in zones)]
    for zone in zones:
        prefix = "SFSS_ZONE_" + zone["id"].upper() + "_"
        for field in ("KIND", "PROFILE", "NIC", "SUBNET", "ADDRESS", "CN", "PORT"):
            value = zone.get(field.lower(), "")
            if value:
                lines.append(f"{prefix}{field}={value}")
    lines.extend(f"{key}={value}" for key, value in globals_.items())
    return "\n".join(lines) + "\n"


def service_block(compose: str, name: str) -> str:
    lines, capture, collecting = compose.splitlines(), [], False
    for line in lines:
        if line.startswith(f"  {name}:"):
            collecting = True
            continue
        if collecting:
            if line and not line.startswith("    "):
                break
            capture.append(line)
    assert capture, f"service {name} not found"
    return "\n".join(capture)


class ManifestValidationTests(unittest.TestCase):
    def load(self, text):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "zones.env"
            path.write_text(text, encoding="utf-8")
            return RENDER.load_manifest(path)

    def test_shipped_example_manifest_is_valid(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "zones.env"
            path.write_text(EXAMPLE.read_text(encoding="utf-8"), encoding="utf-8")
            manifest = RENDER.load_manifest(path)
        self.assertEqual(["green", "red", "admin"], [zone["id"] for zone in manifest["zones"]])

    def test_shell_expansion_and_duplicate_keys_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            sentinel = Path(directory) / "must-not-exist"
            for contents in (f"X=$(touch {sentinel})\n", "SFSS_ZONES=green\nSFSS_ZONES=red\n"):
                path = Path(directory) / "zones.env"
                path.write_text(contents, encoding="utf-8")
                with self.assertRaises(RENDER.ManifestError):
                    RENDER.parse_env(path)
            self.assertFalse(sentinel.exists())

    def test_unknown_zone_field_is_rejected(self):
        with self.assertRaises(RENDER.ManifestError):
            self.load("SFSS_ZONES=green\nSFSS_ZONE_GREEN_KINDZ=data\n")

    def test_overlapping_subnets_are_rejected(self):
        zones = list(DEFAULT_ZONES)
        zones[1] = {**zones[1], "subnet": "172.30.1.0/25"}
        with self.assertRaises(RENDER.ManifestError):
            self.load(manifest_text(zones))

    def test_duplicate_gateway_cn_is_rejected(self):
        zones = list(DEFAULT_ZONES)
        zones[1] = {**zones[1], "cn": "sfss-green-gateway"}
        with self.assertRaises(RENDER.ManifestError):
            self.load(manifest_text(zones))

    def test_missing_nic_is_rejected_outside_local_mode(self):
        zones = list(DEFAULT_ZONES)
        zones[0] = {**zones[0], "nic": ""}
        with self.assertRaises(RENDER.ManifestError):
            self.load(manifest_text(zones))

    def test_nic_is_optional_in_local_mode(self):
        zones = list(DEFAULT_ZONES)
        zones[0] = {**zones[0], "nic": "", "port": "8443"}
        zones[1] = {**zones[1], "port": "8444"}
        zones[2] = {**zones[2], "port": "8445"}
        manifest = self.load(manifest_text(zones, local=True))
        self.assertTrue(manifest["local_mode"])

    def test_profile_must_match_kind(self):
        zones = list(DEFAULT_ZONES)
        zones[2] = {**zones[2], "profile": "data-upload"}
        with self.assertRaises(RENDER.ManifestError):
            self.load(manifest_text(zones))

    def test_reserved_zone_id_is_rejected(self):
        zones = DEFAULT_ZONES + ({"id": "blue", "kind": "data", "profile": "data-upload",
                                  "nic": "eth4", "subnet": "172.30.4.0/24",
                                  "address": "172.30.4.10", "cn": "sfss-blue-gateway"},)
        with self.assertRaises(RENDER.ManifestError):
            self.load(manifest_text(zones))

    def test_management_zone_is_required(self):
        with self.assertRaises(RENDER.ManifestError):
            self.load(manifest_text(zones=DEFAULT_ZONES[:2]))

    def test_address_must_live_inside_subnet(self):
        zones = list(DEFAULT_ZONES)
        zones[1] = {**zones[1], "address": "172.30.9.10"}
        with self.assertRaises(RENDER.ManifestError):
            self.load(manifest_text(zones))

    def test_port_requires_local_mode(self):
        zones = list(DEFAULT_ZONES)
        zones[0] = {**zones[0], "port": "8443"}
        with self.assertRaises(RENDER.ManifestError):
            self.load(manifest_text(zones, local=False))

    def test_duplicate_published_ports_are_rejected(self):
        zones = list(DEFAULT_ZONES)
        zones[0] = {**zones[0], "port": "8443"}
        zones[1] = {**zones[1], "port": "8443"}
        with self.assertRaises(RENDER.ManifestError):
            self.load(manifest_text(zones, local=True))


class RenderingTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.out = Path(self.directory.name)

    def tearDown(self):
        self.directory.cleanup()

    def render(self, zones=DEFAULT_ZONES, local=False):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "zones.env"
            path.write_text(manifest_text(zones, local=local), encoding="utf-8")
            manifest = RENDER.load_manifest(path)
        RENDER.render(manifest, self.out)
        return manifest

    def rendered(self, *parts):
        return (self.out / Path(*parts)).read_text(encoding="utf-8")

    def test_compose_topology_per_zone(self):
        self.render()
        compose = self.rendered("compose.yaml")
        for zone in DEFAULT_ZONES:
            block = service_block(compose, f"{zone['id']}-gateway")
            self.assertIn(f"zone-{zone['id']}:\n        ipv4_address: {zone['address']}", block)
            self.assertIn(f"gw-{zone['id']}-core:", block)
        self.assertRegex(compose, r"driver: macvlan")
        for zone in DEFAULT_ZONES:
            self.assertRegex(compose, rf"driver_opts: {{parent: {zone['nic']}}}")

    def test_gateways_share_no_network(self):
        self.render()
        compose = self.rendered("compose.yaml")
        for zone in DEFAULT_ZONES:
            for other in DEFAULT_ZONES:
                if other["id"] == zone["id"]:
                    continue
                block = service_block(compose, f"{zone['id']}-gateway")
                self.assertNotIn(f"zone-{other['id']}", block, f"{zone['id']} gateway reaches {other['id']} zone network")
                self.assertNotIn(f"gw-{other['id']}-core", block, f"{zone['id']} gateway reaches {other['id']} core network")

    def test_blue_joins_every_gateway_network_and_core_stays_off_zone_networks(self):
        self.render()
        compose = self.rendered("compose.yaml")
        blue = service_block(compose, "blue")
        blue_core_nets = set()
        for line in blue.splitlines():
            stripped = line.strip()
            if stripped.startswith("gw-") and stripped.endswith(":"):
                blue_core_nets.add(stripped[:-1])
        self.assertEqual({f"gw-{zone['id']}-core" for zone in DEFAULT_ZONES}, blue_core_nets)
        for zone in DEFAULT_ZONES:
            self.assertNotIn(f"zone-{zone['id']}:", blue)
        core = service_block(compose, "core")
        self.assertIn("networks: [scanner, identity]", core)
        for zone in DEFAULT_ZONES:
            self.assertNotIn(f"zone-{zone['id']}", core)
            self.assertNotIn(f"gw-{zone['id']}", core)

    def test_blue_identity_map_covers_every_manifest_zone(self):
        self.render()
        blue = self.rendered("nginx", "blue.conf")
        for zone in DEFAULT_ZONES:
            self.assertIn(f"~(^|,)CN={zone['cn']}(,|$) {zone['id']};", blue)
        self.assertIn("green green;", blue)
        self.assertIn("red red;", blue)
        self.assertNotIn("admin admin;", blue)  # 管理区不声明数据区域

    def test_gateway_conf_is_derived_from_manifest(self):
        self.render()
        green = self.rendered("nginx", "green.conf")
        self.assertIn("server_name green-gateway.sfss.internal;", green)
        self.assertIn("zone=sfss_login_green:", green)
        # 门户页面在本网关域名的根路径上，不再按 /green 这样的路径区分。
        self.assertIn("location = / { limit_except GET { deny all; } include /etc/nginx/proxy-green.inc; }", green)
        self.assertIn(r"^/(app\.js|styles\.css|theme-init\.js|assets/[a-z0-9-]+\.(?:png|svg|ico|webp)|favicon\.ico|health)$", green)
        self.assertNotIn("^/(green|", green)
        self.assertIn("include /etc/nginx/proxy-green.inc;", green)
        self.assertIn("location / { return 404; }", green)
        proxy = self.rendered("nginx", "proxy-green.inc")
        self.assertIn("proxy_set_header X-SFSS-Zone green;", proxy)
        self.assertIn("proxy_set_header X-SFSS-Gateway-Role green;", proxy)
        admin_proxy = self.rendered("nginx", "proxy-admin.inc")
        self.assertIn('proxy_set_header X-SFSS-Zone "";', admin_proxy)
        self.assertIn("proxy_set_header X-SFSS-Gateway-Role admin;", admin_proxy)

    def test_profiles_carry_the_expected_route_surface(self):
        self.render()
        green = self.rendered("nginx", "green.conf")
        red = self.rendered("nginx", "red.conf")
        admin = self.rendered("nginx", "admin.conf")
        self.assertIn("/v1/uploads", green)          # 发送方：分片上传
        self.assertIn("/download$", red)             # 接收方：传入下载
        self.assertIn("^/v1/admin/", admin)          # 管理面
        self.assertIn("wecom/callback", admin)
        # 各区域门户都要 /v1/me 渲染当前用户；管理面此前漏了这两条导致控制台 404
        self.assertIn(r"^/v1/(me|objects)$", admin)
        self.assertNotIn("^/v1/admin/", green)
        self.assertNotIn("^/v1/admin/", red)
        # 平台内审批的审批人是域用户，在两个数据区门户处理待办：待办列表只读、审批决定只写；管理接口仍不经过数据区
        for gateway in (green, red):
            self.assertIn("location ~ ^/v1/approvals/pending$ { limit_except GET { deny all; }", gateway)
            self.assertIn("location ~ ^/v1/outbound/[^/]+/decision$ { limit_except POST { deny all; }", gateway)
        self.assertNotIn("/v1/approvals/", admin)      # 管理面看全部申请走 /v1/admin/approval-requests

    def test_local_mode_publishes_ports_without_macvlan(self):
        zones = list(DEFAULT_ZONES)
        zones[0] = {**zones[0], "port": "8443"}
        zones[1] = {**zones[1], "port": "8444"}
        zones[2] = {**zones[2], "port": "8445"}
        self.render(zones, local=True)
        compose = self.rendered("compose.yaml")
        self.assertNotIn("macvlan", compose)
        self.assertIn('ports: ["127.0.0.1:8443:8443"]', compose)
        self.assertIn('ports: ["127.0.0.1:8444:8443"]', compose)

    def test_templates_contain_no_zone_id_literals(self):
        # 契约例外：/v1/admin/ 是后端管理 API 命名空间（server.py 固定路由前缀），
        # 与 MANAGEMENT_ROLE 同属跨层契约，不是区域名。
        for template in TEMPLATES.rglob("*"):
            if not template.is_file():
                continue
            content = template.read_text(encoding="utf-8").replace("/v1/admin/", "/v1/MANAGEMENT-API/")
            for zone in DEFAULT_ZONES:
                self.assertIsNone(re.search(rf"\b{zone['id']}\b", content),
                                  f"{template.name} hardcodes zone {zone['id']!r}")

    def test_render_py_hardcodes_no_zone_id_outside_the_management_role_contract(self):
        source = (ROOT / "deploy/docker-unified/render.py").read_text(encoding="utf-8")
        self.assertEqual(1, source.count(f'MANAGEMENT_ROLE = "{RENDER.MANAGEMENT_ROLE}"'),
                         "management role must live in exactly one documented constant")
        without_role = "\n".join(line for line in source.splitlines() if "MANAGEMENT_ROLE" not in line)
        for zone in DEFAULT_ZONES:
            self.assertIsNone(re.search(rf"\b{zone['id']}\b", without_role),
                              f"render.py hardcodes zone {zone['id']!r}")

    def test_zone_registry_env_matches_the_backend_spec(self):
        self.render()
        content = self.rendered("zone-registry.env")
        self.assertIn("SFSS_ZONES=", content)
        spec = content.split("SFSS_ZONES=", 1)[1].strip()
        from sfss.zones import parse_zones
        registry = parse_zones(spec)
        self.assertEqual({"green", "red", "admin"}, registry.ids)
        self.assertEqual(frozenset({"green"}), registry.zones_with("inbound_upload"))
        self.assertEqual(frozenset({"admin"}), registry.management_ids)

    def test_adding_a_zone_only_touches_the_manifest(self):
        lab = {"id": "lab", "kind": "data", "profile": "data-upload", "nic": "eth4",
               "subnet": "172.30.4.0/24", "address": "172.30.4.10", "cn": "sfss-lab-gateway"}
        first, second = self.out / "first", self.out / "second"
        RENDER.render(self.load_manifest(manifest_text()), first)
        RENDER.render(self.load_manifest(manifest_text(DEFAULT_ZONES + (lab,))), second)
        compose = (second / "compose.yaml").read_text(encoding="utf-8")
        blue = (second / "nginx" / "blue.conf").read_text(encoding="utf-8")
        self.assertIn("lab-gateway:", compose)
        self.assertIn("gw-lab-core:", compose)
        self.assertIn("~(^|,)CN=sfss-lab-gateway(,|$) lab;", blue)
        self.assertTrue((second / "nginx" / "lab.conf").exists())
        self.assertTrue((second / "nginx" / "proxy-lab.inc").exists())
        block = service_block(compose, "lab-gateway")
        for other in DEFAULT_ZONES:
            self.assertNotIn(f"gw-{other['id']}-core", block)
        for name in ("green.conf", "red.conf", "admin.conf", "proxy-green.inc", "proxy-red.inc", "proxy-admin.inc"):
            self.assertEqual((first / "nginx" / name).read_bytes(),
                             (second / "nginx" / name).read_bytes(), f"{name} changed after adding a zone")

    def load_manifest(self, text):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "zones.env"
            path.write_text(text, encoding="utf-8")
            return RENDER.load_manifest(path)

    def test_check_cli_exit_codes(self):
        ok = subprocess.run([sys.executable, str(ROOT / "deploy/docker-unified/render.py"),
                             "--zones", str(EXAMPLE), "--check"], capture_output=True, text=True)
        self.assertEqual(0, ok.returncode, ok.stderr)
        with tempfile.TemporaryDirectory() as directory:
            bad = Path(directory) / "zones.env"
            bad.write_text("SFSS_ZONES=green\n", encoding="utf-8")
            rejected = subprocess.run([sys.executable, str(ROOT / "deploy/docker-unified/render.py"),
                                       "--zones", str(bad), "--check"], capture_output=True, text=True)
        self.assertEqual(2, rejected.returncode)
        self.assertIn("manifest rejected", rejected.stderr)


if __name__ == "__main__":
    unittest.main()
