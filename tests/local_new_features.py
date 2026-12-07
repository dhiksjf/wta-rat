#!/usr/bin/env python3
"""Local check of the expanded agent command set against a running local C2."""
import base64
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.parse
import urllib.request

BASE = "http://127.0.0.1:18080"
TOKEN = "wta-admin-8443"
TMP = os.path.join(os.environ.get("TEMP", "."), "wta_newfeat")
PASS, FAIL = [], []


def call(path, method="GET", body=None, timeout=20):
    data = json.dumps(body).encode() if body is not None else None
    sep = "&" if "?" in path else "?"
    req = urllib.request.Request(BASE + path + sep + "token=" + TOKEN, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, json.loads(r.read().decode())


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(("PASS  " if cond else "FAIL  ") + name + ("" if cond else " :: " + str(detail)[:240]), flush=True)


def run(sid, kind, arg="", timeout=45):
    _, r = call("/api/session/%s/command" % sid, "POST", {"type": kind, "arg": arg})
    end = time.time() + timeout
    while time.time() < end:
        _, res = call("/api/session/%s/result/%s" % (sid, r["id"]))
        if isinstance(res, dict) and "data" in res:
            return res
        time.sleep(0.35)
    return {"ok": False, "data": "timeout"}


def main():
    os.makedirs(TMP, exist_ok=True)
    _, sessions = call("/api/sessions")
    target = next((s for s in sessions["sessions"] if s.get("agent_ver") == "2.4.0" and s.get("status") == "online"), None)
    if not target:
        print("no 2.4.0 session")
        return 1
    sid = target["id"]
    print("session", sid)

    r = run(sid, "reg", "set\x1fHKCU\\Software\\WTAMatrixTest\x1fTest\x1fhello")
    check("registry set", r.get("ok"), r)
    r = run(sid, "reg", "get\x1fHKCU\\Software\\WTAMatrixTest\x1fTest")
    check("registry get", r.get("data") == "hello", r)
    r = run(sid, "reg", "del\x1fHKCU\\Software\\WTAMatrixTest\x1fTest")
    check("registry del", r.get("ok"), r)

    r = run(sid, "svc", "status\x1fSpooler")
    check("service status", r.get("ok") and "Spooler" in r.get("data", ""), r)

    r = run(sid, "windows")
    check("windows", r.get("ok") and len(r.get("data", "")) > 10, len(r.get("data", "")))
    r = run(sid, "autoruns")
    check("autoruns", r.get("ok") and "Run" in r.get("data", ""), len(r.get("data", "")))
    r = run(sid, "wifi")
    check("wifi", r.get("ok") and "[" in r.get("data", ""), r)
    r = run(sid, "scan", "127.0.0.1\x1f80,443,445")
    check("port scan", r.get("ok") and "port" in r.get("data", ""), r)

    r = run(sid, "start", "notepad.exe")
    check("start process", r.get("ok") and "started pid" in r.get("data", ""), r)
    if r.get("ok"):
        pid = r["data"].split()[-1]
        r2 = run(sid, "suspend", pid)
        check("suspend process", r2.get("ok"), r2)
        r3 = run(sid, "resume", pid)
        check("resume process", r3.get("ok"), r3)
        run(sid, "kill", pid)

    with open(os.path.join(TMP, "secret.txt"), "w") as fh:
        fh.write("local-secret-token")
    r = run(sid, "grep", "local-secret-token\x1f" + TMP)
    check("grep", r.get("ok") and "secret.txt" in r.get("data", ""), r)
    r = run(sid, "preview", os.path.join(TMP, "secret.txt"))
    check("preview", r.get("ok") and "local-secret-token" in r.get("data", ""), r)

    payload = "0123456789abcdef"
    r = run(sid, "upload", os.path.join(TMP, "blob.bin") + "\x1f" + base64.b64encode(payload.encode()).decode())
    check("upload for chunk", r.get("ok"), r)
    r = run(sid, "download", os.path.join(TMP, "blob.bin") + "\x1f0\x1f4")
    ok = False
    if r.get("ok"):
        try:
            ok = base64.b64decode(r["data"]).decode() == "0123" and r.get("total") == 16
        except Exception:
            ok = False
    check("chunked download", ok, r)
    r = run(sid, "download", os.path.join(TMP, "blob.bin") + "\x1f12\x1f4")
    ok = False
    if r.get("ok"):
        try:
            ok = base64.b64decode(r["data"]).decode() == "cdef" and r.get("eof") is True
        except Exception:
            ok = False
    check("chunked download tail", ok, r)

    st, exp = call("/api/session/%s/export" % sid)
    check("session export", st == 200 and exp.get("info", {}).get("hostname"), exp)
    st, act = call("/api/activity?limit=10")
    check("activity endpoint", st == 200 and isinstance(act.get("events"), list), act)

    print("\n%d passed, %d failed" % (len(PASS), len(FAIL)))
    return 0 if not FAIL else 1


if __name__ == "__main__":
    sys.exit(main())
