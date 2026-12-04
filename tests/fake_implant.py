#!/usr/bin/env python3
"""Test implant: checks in to a local C2 and answers commands with deterministic output."""
import json
import os
import socket
import sys
import time

host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
port = int(sys.argv[2]) if len(sys.argv) > 2 else 8443
sid = sys.argv[3] if len(sys.argv) > 3 else "wta-demo-01"

info = {
    "hostname": "DEMO-WIN11",
    "user": "DEMO\\operator",
    "domain": "DEMO.local",
    "os": "Windows 11 Pro",
    "os_build": "22631",
    "arch": "AMD64",
    "ip": "192.168.1.42",
    "pid": 4412,
    "privilege": "SYSTEM/ADMIN",
    "pwd": "C:\\Users\\operator",
    "av": "Windows Defender",
    "uptime_s": 48213,
    "tags": "WTA,demo",
}

while True:
    try:
        s = socket.create_connection((host, port), timeout=5)
        s.settimeout(None)
        f = s.makefile("rwb")
        f.write((json.dumps({"channel": "hello", "id": sid, "info": info}) + "\n").encode())
        f.flush()
        while True:
            line = f.readline()
            if not line:
                break
            cmd = json.loads(line.decode("utf-8", "replace"))
            if cmd.get("channel") != "command":
                continue
            kind = cmd.get("type", "")
            arg = cmd.get("arg", "")
            outputs = {
                "shell": "Volume in drive C is OS\n Directory of C:\\Users\\operator\n\nDEMO-PC> " + arg + "\nresolved OK",
                "sysinfo": json.dumps(info),
                "ping": "pong",
                "ps": "  PID ProcessName      CPU WorkingSet\n4412 demo-agent      0.12 20480\n    1 System         0.01  4096",
                "screenshot": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8DwHwAFAAH/q842iQAAAABJRU5ErkJggg==",
                "list": '[{"name":"notes.txt","isDir":false,"size":42,"modified":"2026-12-04T12:00:00"}]',
                "clipboard": "clipboard text",
                "selfdestruct": "self-destruct requested",
            }
            time.sleep(1.0)
            data = outputs.get(kind, "demo result for " + kind + " " + arg)
            out = {"channel": "result", "id": cmd["id"], "ok": True, "data": data, "binary": kind == "screenshot", "filename": "screenshot.png"}
            f.write((json.dumps(out) + "\n").encode())
            f.flush()
    except Exception:
        pass
    finally:
        try:
            s.close()
        except Exception:
            pass
    time.sleep(3)
