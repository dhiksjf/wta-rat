#!/usr/bin/env python3
"""Create the Koyeb app/service from the GitHub repo using the Koyeb API.

Koyeb's API base is https://app.koyeb.com/v1 (api.koyeb.com no longer resolves).
"""
import json
import os
import sys
import urllib.error
import urllib.request

TOKEN = os.environ.get("KOYEB_TOKEN", "")
BASE = "https://app.koyeb.com/v1"
APP = "wta-rat"
SERVICE = "c2"
REPO = "github.com/dhiksjf/wta-rat"
APP_ID = os.environ.get("KOYEB_APP_ID", "")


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

    st, apps = api("/apps?limit=100")
    if st != 200:
        print("list apps failed:", st, apps)
        return 1
    app = next((a for a in apps.get("apps", []) if a.get("name") == APP), None)
    if not app:
        st, res = api("/apps", "POST", {"name": APP})
        if st not in (200, 201):
            print("create app failed:", st, res)
            return 1
        app = res.get("app", res)
    app_id = APP_ID or app.get("id")
    print("app:", APP, app_id)

    st, services = api("/services?limit=100")
    existing = next((s for s in services.get("services", []) if s.get("name") == SERVICE), None)

    definition = {
        "type": "WEB",
        "instance_types": [{"type": "free"}],
        "regions": ["fra"],
        "git": {"repository": REPO, "branch": "main",
                "docker": {"dockerfile": "Dockerfile"}},
        "ports": [{"port": 8080, "protocol": "http"},
                  {"port": 8443, "protocol": "tcp"}],
        "routes": [{"port": 8080, "path": "/"}],
        "scalings": [{"min": 0, "max": 1}],
        "env": [{"key": "PANEL_TOKEN", "value": "wta-admin-8443"},
                {"key": "C2_PORT", "value": "8443"}],
    }
    body = {"app_id": app_id, "name": SERVICE, "definition": definition}

    if existing:
        st, res = api("/services/" + existing["id"], "PATCH", body)
    else:
        st, res = api("/services", "POST", body)
    if st not in (200, 201):
        print("service deploy failed:", st, res)
        return 1
    print("service:", SERVICE, "deployed")
    print("panel and listener are available on the app's assigned domain")
    return 0


if __name__ == "__main__":
    sys.exit(main())
