"""The deployment direction a smoke run exercises: every name that differs between inbound, outbound and
bidirectional, in one place.

``harness.py --direction`` picks it (inbound unless said otherwise), records it in the fixture (``qa.json``) and exports
SFSS_SMOKE_DIRECTION for the processes it starts; ``prepare.py`` reads the variable, the stages read the fixture. The
naming is the kit's own: ``manage.direction_profile`` decides the same container paths, blue ingress name and image
prefix when the kit renders, and the portal hostnames are the ``server_name`` lines of the gateway templates.
``tests/test_docker_production.py`` checks that this module agrees with both, so a change to the kit fails there first.

A deployment carries one or two *legs*: a leg is one transfer direction end to end — inbound uploads at the green
portal and downloads at the red one; outbound submits at the red portal, is approved at the green one (the side the
approved file lands at) and downloads there. An inbound or outbound deployment has exactly its own leg; a bidirectional
deployment has both. Stages take ``legs(direction)`` and run what they assert once per leg.
"""
import json
import os
from pathlib import Path

VARIABLE = "SFSS_SMOKE_DIRECTION"
MODES = ("inbound", "outbound", "bidirectional")
SHORT = {"inbound": "in", "outbound": "out", "bidirectional": "bi"}
ZONES = ("green", "red", "admin")
LANDING_HOST = "sfss.example.internal"        # the strict landing entry: the same name for every direction


def profile(mode=None):
    """The profile of one deployment direction; without ``mode`` it is SFSS_SMOKE_DIRECTION, inbound when unset.

    ``upload_zone`` / ``download_zone`` / ``upload_key`` / the token permissions describe the deployment's own leg and
    are None for a bidirectional deployment, which has two: use ``legs()`` for the legs of any deployment."""
    mode = os.environ.get(VARIABLE, "inbound") if mode is None else mode
    mode = str(mode or "inbound").strip().lower()
    if mode not in MODES:
        raise ValueError(f"the smoke direction must be inbound, outbound or bidirectional, not {mode!r}")
    short = SHORT[mode]
    single = mode != "bidirectional"
    upload, download = (("green", "red") if mode == "inbound" else ("red", "green")) if single else (None, None)
    return {"mode": mode, "short": short,
            "portal_hosts": {zone: f"{zone}-{short}.sfss.example.internal" for zone in ZONES},
            "keycloak_host": f"keycloak-{short}.sfss.example.internal",
            "blue_common_name": f"blue-{short}-sfss.internal",
            # the core's data directory inside its container: no direction suffix for the single core of both directions
            "data_dir": "/srv/sfss" if mode == "bidirectional" else f"/srv/sfss-{mode}",
            "image_prefix": f"sfss-{mode}",                  # build tags of the kit: <prefix>-production:<release>, <prefix>-updater:<release>
            "upload_zone": upload, "download_zone": download,
            "upload_key": f"{mode}_upload_cidrs" if single else None,       # the network-policy key holding the upload source networks
            "upload_permission": f"{mode}_upload" if single else None, "download_permission": f"{mode}_download" if single else None}


def leg(direction, name):
    """One transfer direction as it runs on this fixture. The portal hostnames, the blue ingress name and the image
    prefix stay the deployment's (they are named after the deployment direction); the zones, the route and the
    permissions are the leg's."""
    upload, download = ("green", "red") if name == "inbound" else ("red", "green")
    return {**direction, "flow": name, "inbound": name == "inbound",
            "upload_zone": upload, "download_zone": download,
            "upload_key": f"{name}_upload_cidrs", "upload_permission": f"{name}_upload",
            "download_permission": f"{name}_download"}


def legs(direction):
    """The transfer directions this deployment carries, in the order the stages run them: one for a single-direction
    deployment (its own), two for a bidirectional one (inbound first, then outbound with its approval)."""
    names = ("inbound", "outbound") if direction["mode"] == "bidirectional" else (direction["mode"],)
    return [leg(direction, name) for name in names]


def fixture(root):
    """The direction a fixture was built for, as harness.py recorded it in its qa.json."""
    settings = json.loads((Path(root) / "qa.json").read_text())
    chosen = os.environ.get(VARIABLE)
    if chosen and chosen != settings.get("direction"):
        raise ValueError(f"the fixture was built for {settings.get('direction')!r}, but {VARIABLE} says {chosen!r}")
    return profile(settings.get("direction"))
