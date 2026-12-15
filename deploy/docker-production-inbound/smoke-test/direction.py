"""The deployment direction a smoke run exercises: every name that differs between inbound and outbound, in one place.

``harness.py --direction`` picks it (inbound unless said otherwise), records it in the fixture (``qa.json``) and exports
SFSS_SMOKE_DIRECTION for the processes it starts; ``prepare.py`` reads the variable, the stages read the fixture. The
naming is the kit's own: ``manage.direction_profile`` decides the same container paths, blue ingress name and image
prefix when the kit renders, and the portal hostnames are the ``server_name`` lines of the gateway templates.
``tests/test_docker_production.py`` checks that this module agrees with both, so a change to the kit fails there first.
"""
import json
import os
from pathlib import Path

VARIABLE = "SFSS_SMOKE_DIRECTION"
MODES = ("inbound", "outbound")
ZONES = ("green", "red", "admin")
LANDING_HOST = "sfss.example.internal"        # the strict landing entry: the same name for either direction


def profile(mode=None):
    """The profile of one direction; without ``mode`` it is SFSS_SMOKE_DIRECTION, inbound when unset."""
    mode = os.environ.get(VARIABLE, "inbound") if mode is None else mode
    mode = str(mode or "inbound").strip().lower()
    if mode not in MODES:
        raise ValueError(f"the smoke direction must be inbound or outbound, not {mode!r}")
    short = "in" if mode == "inbound" else "out"
    upload, download = ("green", "red") if mode == "inbound" else ("red", "green")
    return {"mode": mode, "short": short,
            "portal_hosts": {zone: f"{zone}-{short}.sfss.example.internal" for zone in ZONES},
            "keycloak_host": f"keycloak-{short}.sfss.example.internal",
            "blue_common_name": f"blue-{short}-sfss.internal",
            "data_dir": f"/srv/sfss-{mode}",                 # the core's data directory inside its container
            "image_prefix": f"sfss-{mode}",                  # build tags of the kit: <prefix>-production:<release>, <prefix>-updater:<release>
            "upload_zone": upload, "download_zone": download,
            "upload_key": f"{mode}_upload_cidrs",            # the network-policy key holding the upload source networks
            "upload_permission": f"{mode}_upload", "download_permission": f"{mode}_download"}    # service-token permissions


def fixture(root):
    """The direction a fixture was built for, as harness.py recorded it in its qa.json."""
    settings = json.loads((Path(root) / "qa.json").read_text())
    chosen = os.environ.get(VARIABLE)
    if chosen and chosen != settings.get("direction"):
        raise ValueError(f"the fixture was built for {settings.get('direction')!r}, but {VARIABLE} says {chosen!r}")
    return profile(settings.get("direction"))
