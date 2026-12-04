#!/usr/bin/env python3
"""Create the Koyeb app/service from the GitHub repo using the Koyeb API."""
import json
import os
import sys
import urllib.error
import urllib.request

TOKEN = os.environ.get("KOYEB_TOKEN", "")
BASE = "https://api.koyeb.com/v1"
APP = "wta-rat"
SERVICE = "c2"
REPO = "github.com/dhiksjf/wta-rat"


def api(path, method="GET", payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method,
                                 headers={"Authorization": "Bearer " + TOKEN,
                                          "Content-Type": "application/json",
                                          "User-Agent": "wta-deploy"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read().decode("utf-8", "replace")
            return r.status, json.loads(raw) if raw.strip().startswith(("{", "[")) else raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, raw


def main():
    if not TOKEN:
        print("KOYEB_TOKEN missing", file=sys.stderr)
        return 1

    st, apps = api("/apps")
    if st != 200:
        print("list apps failed:", st, apps)
        return 1
    found = next((a for a in apps.get("apps", []) if a.get("name") == APP), None)
    if not found:
        st, found = api("/apps", "POST", {"name": APP})
        if st not in (200, 201):
            print("create app failed:", st, found)
            return 1
    app_id = found.get("id")
    print("app:", APP, app_id)

    body = {
        "appId": app_id,
        "name": SERVICE,
        "type": "WEB",
        "deployment": {
            "git": {"repository": REPO, "branch": "main"},
            "docker": {"dockerfile": "Dockerfile"},
            "env": [
                {"key": "PANEL_TOKEN", "value": "wta-admin-8443"},
                {"key": "C2_PORT", "value": "8443"},
            ],
        },
        "ports": [
            {"port": 8080, "protocol": "http"},
            {"port": 8443, "protocol": "tcp"},
        ],
    }
    st, services = api("/services")
    exists = st == 200 and any(s.get("name") == SERVICE for s in services.get("services", []))
    if exists:
        st, res = api("/services/%s" % SERVICE, "PATCH", body)
    else:
        st, res = api("/services", "POST", body)
    if st not in (200, 201):
        print("service deploy failed:", st, res)
        return 1
    print("service:", SERVICE, "deployed")
    print("panel: https://%s-%s.koyeb.app" % (SERVICE, APP))
    print("implant listener: %s-%s.koyeb.app:8443" % (SERVICE, APP))
    return 0


if __name__ == "__main__":
    sys.exit(main())
