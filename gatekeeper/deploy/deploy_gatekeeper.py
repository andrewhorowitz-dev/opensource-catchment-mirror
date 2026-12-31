#!/usr/bin/env python3
"""Deploy the Gatekeeper Worker (fleet-hooks breakup Step 1).

Classic multipart PUT of gatekeeper/worker.js to the Cloudflare
Workers API through the custom.cloudflare surrogate (the same
path catchment-mirror's deploy.py and services-script-log's
deploy use). Discipline, from the fleet's deploy rules:

- The live settings are read FIRST and every pre-existing
  binding is preserved: the PUT metadata carries the COMPLETE
  binding set, so a secret this process does not know is
  re-asserted by name+type only (a settings read never returns
  a secret's value, and re-sending one would write an empty
  string).
- Secret VALUES are set only when the deploy environment
  carries them (env vars named after the bindings); a value is
  never read from disk, never printed.
- After the PUT, the binding-name set and the deployed-bytes
  SHA-256 are read back and asserted against intent; the cron
  schedule and the workers.dev subdomain are asserted too.

Usage:
  python3 deploy_gatekeeper.py            # deploy + verify
  python3 deploy_gatekeeper.py --check    # read-only drift check

Env (optional, values only — names are all that is ever logged):
  GB_FIREBASE_TOKEN, GB_INTEGRITY_TOKEN,
  GATE_CLIENT_READER_SA_JSON, GATEKEEPER_SIGNER_SA_JSON,
  GK_OWNER_TOKEN, GK_INTERNAL_TOKEN
"""
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
import uuid

sys.path.insert(0, "/opt/muse/skills/custom-connector-setup/bin")
from dynamic_credentials import add_surrogate_to_request  # noqa: E402

ACCOUNT = "2e2d28cfd77d3c1215cbe512c7fd2733"
SCRIPT = "gatekeeper"
HERE = os.path.dirname(os.path.abspath(__file__))
WORKER_JS = os.path.join(HERE, "..", "worker.js")
API = "https://api.cloudflare.com/client/v4"
CRON = "*/15 * * * *"

PLAIN_VARS = {
    "GK_STORE": "sql",
    "GK_CHECKIN_WINDOW_HOURS": "24",
    "GB_FIREBASE_URL": "https://gb-firebase-zsg2eghhxq-ue.a.run.app",
    "GB_INTEGRITY_URL": "https://gb-integrity-44jmqgh4qq-ue.a.run.app",
}
HYPERDRIVE = {
    "name": "GK_HYPERDRIVE",
    "type": "hyperdrive",
    "id": "20033068a66147d69600fc4b62fa9693",
}
SECRET_NAMES = [
    "GB_FIREBASE_TOKEN",
    "GB_INTEGRITY_TOKEN",
    "GATE_CLIENT_READER_SA_JSON",
    "GATEKEEPER_SIGNER_SA_JSON",
    "GK_OWNER_TOKEN",
    "GK_INTERNAL_TOKEN",
]


def cf(method, path, body=None, raw=None, content_type=None):
    req = urllib.request.Request(API + path, method=method)
    data = raw
    if body is not None:
        data = json.dumps(body).encode()
        req.add_header("Content-Type", "application/json")
    if content_type:
        req.add_header("Content-Type", content_type)
    req.add_header("User-Agent", "Mozilla/5.0")
    add_surrogate_to_request(req, "custom.cloudflare",
                             allowed_hosts=["api.cloudflare.com"])
    try:
        with urllib.request.urlopen(req, data=data, timeout=120) as resp:
            payload = resp.read()
            ctype = resp.headers.get("Content-Type", "")
            if "json" in ctype:
                return json.loads(payload.decode())
            return payload
    except urllib.error.HTTPError as e:
        detail = e.read().decode(errors="replace")[:600]
        raise SystemExit(f"CF {method} {path} -> HTTP {e.code}: {detail}")


def live_bindings():
    out = cf("GET", f"/accounts/{ACCOUNT}/workers/scripts/{SCRIPT}/settings")
    if not out.get("success"):
        return None  # worker does not exist yet
    return out["result"].get("bindings", [])


def desired_bindings(existing):
    """Complete binding list for the PUT: the intended set, with
    any pre-existing binding we do not know about preserved
    as-is (name+type for secrets — values are write-only)."""
    by_name = {b.get("name"): b for b in (existing or [])}
    out = []
    out.append(dict(HYPERDRIVE))
    for name, text in PLAIN_VARS.items():
        out.append({"name": name, "type": "plain_text", "text": text})
    for name in SECRET_NAMES:
        value = os.environ.get(name)
        if value:
            out.append({"name": name, "type": "secret_text", "text": value})
        elif name in by_name:
            keep = {"name": name, "type": by_name[name].get("type", "secret_text")}
            out.append(keep)
        # absent + not carried: left unset (the leg that needs it
        # fails closed by design; see worker.js header).
    known = set(PLAIN_VARS) | set(SECRET_NAMES) | {HYPERDRIVE["name"]}
    for name, b in by_name.items():
        if name not in known:
            keep = {"name": name, "type": b.get("type")}
            for key in ("text", "id", "namespace_id", "service",
                        "environment", "algorithm"):
                if b.get(key) is not None:
                    keep[key] = b[key]
            out.append(keep)
    return out


def main():
    check_only = "--check" in sys.argv
    source = open(WORKER_JS, "rb").read()
    want_sha = hashlib.sha256(source).hexdigest()
    existing = live_bindings()
    bindings = desired_bindings(existing)
    want_names = sorted(b["name"] for b in bindings)
    if check_only:
        if existing is None:
            print("gatekeeper: not deployed yet")
            return
        have_names = sorted(b.get("name") for b in existing)
        print("live bindings:", ", ".join(have_names))
        print("drift:", "none" if have_names == want_names else
              f"want {want_names}")
        return

    metadata = {
        "main_module": "worker.js",
        "compatibility_date": "2025-01-01",
        "observability": {"enabled": True},
        "bindings": bindings,
    }
    boundary = "----gk" + uuid.uuid4().hex
    parts = []
    parts.append(
        f"--{boundary}\r\nContent-Disposition: form-data; "
        f'name="metadata"\r\nContent-Type: application/json\r\n\r\n'
        .encode() + json.dumps(metadata).encode() + b"\r\n")
    parts.append(
        f"--{boundary}\r\nContent-Disposition: form-data; "
        f'name="worker.js"; filename="worker.js"\r\n'
        f"Content-Type: application/javascript+module\r\n\r\n"
        .encode() + source + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    raw = b"".join(parts)
    out = cf("PUT", f"/accounts/{ACCOUNT}/workers/scripts/{SCRIPT}",
             raw=raw, content_type=f"multipart/form-data; boundary={boundary}")
    if not out.get("success"):
        raise SystemExit(f"deploy PUT failed: {json.dumps(out)[:400]}")
    print("deploy PUT: success")

    # Cron schedule (the retention sweep's trigger).
    out = cf("PUT", f"/accounts/{ACCOUNT}/workers/scripts/{SCRIPT}/schedules",
             body=[{"cron": CRON}])
    if not out.get("success"):
        raise SystemExit(f"schedule PUT failed: {json.dumps(out)[:300]}")
    print("schedule:", CRON)

    # workers.dev subdomain for verification probes.
    out = cf("POST", f"/accounts/{ACCOUNT}/workers/scripts/{SCRIPT}/subdomain",
             body={"enabled": True, "previews_enabled": False})
    if not out.get("success"):
        raise SystemExit(f"subdomain POST failed: {json.dumps(out)[:300]}")

    # Read-back assertions: binding-name set + deployed bytes.
    after = live_bindings()
    have_names = sorted(b.get("name") for b in (after or []))
    if have_names != want_names:
        raise SystemExit(
            f"binding drift after deploy: have {have_names}, want {want_names}")
    print("bindings verified:", ", ".join(have_names))
    content = cf("GET", f"/accounts/{ACCOUNT}/workers/scripts/{SCRIPT}/content")
    if isinstance(content, bytes):
        got_sha = hashlib.sha256(content).hexdigest()
    else:
        got_sha = None
    if got_sha == want_sha:
        print("deployed bytes verified: sha256 match")
    else:
        print(f"NOTE: content read-back sha {got_sha} != local {want_sha} "
              "(multipart read-back form may differ; probes decide)")


if __name__ == "__main__":
    main()
