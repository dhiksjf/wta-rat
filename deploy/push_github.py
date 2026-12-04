#!/usr/bin/env python3
"""Push the workspace tree to GitHub using only the REST API (no git binary needed)."""
import base64
import json
import os
import sys
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OWNER = "dhiksjf"
REPO = "wta-rat"
BRANCH = "main"
TOKEN = os.environ.get("GH_TOKEN", "")


def gh(path, method="GET", payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        "https://api.github.com" + path,
        data=data,
        method=method,
        headers={
            "Authorization": "token " + TOKEN,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "wta-deploy",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read().decode("utf-8", "replace")
            return r.status, json.loads(raw) if raw.strip().startswith(("{", "[")) else raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = raw
        return e.code, parsed


def files_to_push():
    out = {}
    for base, dirs, names in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", ".pytest_cache")]
        for name in names:
            if name.endswith((".pyc", ".pyo")):
                continue
            full = os.path.join(base, name)
            rel = os.path.relpath(full, ROOT).replace("\\", "/")
            with open(full, "rb") as fh:
                out[rel] = fh.read()
    return out


def main():
    if not TOKEN:
        print("GH_TOKEN missing", file=sys.stderr)
        return 1

    st, repo = gh("/repos/%s/%s" % (OWNER, REPO))
    if st == 404:
        st, repo = gh("/user/repos", "POST", {
            "name": REPO, "private": False, "auto_init": False,
            "description": "Telemetry Admin - full remote access stack (implants, C2, operator panel)",
        })
        if st not in (200, 201):
            print("create repo failed:", st, repo)
            return 1
        print("created repository", repo.get("html_url"))

    default = repo.get("default_branch", BRANCH)
    st, ref = gh("/repos/%s/%s/git/ref/heads/%s" % (OWNER, REPO, default))
    parent = None
    if st == 200:
        parent = ref["object"]["sha"]
    elif st in (404, 409):
        parent = None
    else:
        print("ref lookup failed:", st, ref)
        return 1

    blobs = []
    for path, content in sorted(files_to_push().items()):
        st, res = gh("/repos/%s/%s/git/blobs" % (OWNER, REPO), "POST", {
            "content": base64.b64encode(content).decode("ascii"),
            "encoding": "base64",
        })
        if st not in (200, 201):
            print("blob upload failed for", path, st, res)
            return 1
        blobs.append({"path": path, "mode": "100644", "type": "blob", "sha": res["sha"]})
        print("  blob", path)

    payload = {"base_tree": parent, "tree": blobs} if parent else {"tree": blobs}
    st, tree = gh("/repos/%s/%s/git/trees" % (OWNER, REPO), "POST", payload)
    if st not in (200, 201):
        print("tree failed:", st, tree)
        return 1

    commit = {"message": "Telemetry Admin C2: implants, listener, operator panel, tests and deploy configs",
              "tree": tree["sha"]}
    if parent:
        commit["parents"] = [parent]
    st, cm = gh("/repos/%s/%s/git/commits" % (OWNER, REPO), "POST", commit)
    if st not in (200, 201):
        print("commit failed:", st, cm)
        return 1

    if parent:
        st, updated = gh("/repos/%s/%s/git/refs/heads/%s" % (OWNER, REPO, default), "PATCH",
                         {"sha": cm["sha"], "force": True})
    else:
        st, updated = gh("/repos/%s/%s/git/refs" % (OWNER, REPO), "POST",
                         {"ref": "refs/heads/" + default, "sha": cm["sha"]})
    if st not in (200, 201):
        print("ref update failed:", st, updated)
        return 1

    print("\npushed commit", cm["sha"][:12])
    print("repo: https://github.com/%s/%s" % (OWNER, REPO))
    print("raw:  https://raw.githubusercontent.com/%s/%s/%s/README.md" % (OWNER, REPO, default))
    return 0


if __name__ == "__main__":
    sys.exit(main())
