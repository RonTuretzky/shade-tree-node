#!/usr/bin/env python3
"""Drive the board's setup page over the home network, as the page's own JS does.

    python3 -I tools/setup_client.py --host <board IP> --password-file ap_pass.txt state
    python3 -I tools/setup_client.py --host shadenode-xxxx.local --password-file ap_pass.txt login state start

Commands, in order: `anon` (what an unauthenticated client gets on each route), `login`,
`badlogin`, `state`, `page`, `qr`, `backup` (must be refused on the LAN), `sleep<seconds>`, and
the ones that change the board, which need `--allow-changes`: `start` (the consent tap),
`scan`, `cancel`, `finish` (restarts the board as a node). State is printed with the wallet
address and chain fields; never the password or a key.

Home network only. Before anything else it asks for the state without a session and stops
if the board answers as over its own hotspot, where nothing needs a login, so that `anon`
(which posts to `start`, `finish` and `backup` to see them refused) cannot give consent,
restart the board or show the backup key there.
"""
import argparse
import hashlib
import hmac
import http.client
import json
import sys
import time

LOGIN_CONTEXT = "shadenode-setup-login\n"
# Commands that change the board (need --allow-changes).
CHANGES = ("start", "scan", "cancel", "finish")


class Client:
    def __init__(self, host, port=80):
        self.host, self.port, self.cookie = host, port, None

    def call(self, method, path, body=None, setup_header=True, host_header=None):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=10)
        headers = {"Host": host_header or (self.host if self.port == 80 else f"{self.host}:{self.port}")}
        if setup_header:
            headers["X-Shade-Setup"] = "1"
        if self.cookie:
            headers["Cookie"] = self.cookie
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        started = time.monotonic()
        conn.request(method, path, body=data, headers=headers)
        r = conn.getresponse()
        raw = r.read()
        ms = int((time.monotonic() - started) * 1000)
        cookie = r.getheader("Set-Cookie")
        if cookie and cookie.startswith("sn_setup="):
            self.cookie = cookie.split(";")[0]
        conn.close()
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = None
        return r.status, parsed, raw, ms


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=80)
    ap.add_argument("--password-file")
    ap.add_argument("--allow-changes", action="store_true",
                    help="allow start, scan, cancel and finish, which change the board")
    ap.add_argument("commands", nargs="+")
    args = ap.parse_args()
    changing = [c for c in args.commands if c in CHANGES]
    if changing and not args.allow_changes:
        print(f"{', '.join(changing)} change the board; add --allow-changes to send them")
        return 2
    c = Client(args.host, args.port)
    status, j, _, _ = Client(args.host, args.port).call("GET", "/api/state")
    if status == 200 and isinstance(j, dict) and j.get("via") != "lan":
        print(f"the board answered as over its own hotspot (via={j.get('via')!r}), where nothing "
              "needs a login: this tool is for the home network only")
        return 2
    for cmd in args.commands:
        if cmd == "anon":
            anon = Client(args.host, args.port)
            for method, path, body in [("GET", "/", None), ("GET", "/api/state", None),
                                       ("GET", "/wallet.svg", None), ("POST", "/api/scan", {}),
                                       ("POST", "/api/start", {}), ("POST", "/api/backup", {"confirm": "show-backup-key"}),
                                       ("POST", "/api/finish", {}), ("POST", "/api/challenge", {})]:
                status, j, raw, ms = anon.call(method, path, body)
                kind = "html" if raw[:15].lower().startswith(b"<!doctype") or raw[:2] == b"\x1f\x8b" else (sorted(j) if isinstance(j, dict) else len(raw))
                print(f"anon {method} {path} -> {status} {kind} {ms}ms")
            status, _, _, _ = anon.call("GET", "/api/state", host_header="evil.example")
            print(f"anon GET /api/state Host=evil.example -> {status}")
            status, _, _, _ = anon.call("POST", "/api/challenge", {}, setup_header=False)
            print(f"anon POST /api/challenge without X-Shade-Setup -> {status}")
        elif cmd in ("login", "badlogin"):
            password = open(args.password_file).read().strip() if cmd == "login" else "not-the-password-1"
            status, j, _, ms = c.call("POST", "/api/challenge", {})
            nonce = j.get("nonce") if j else None
            print(f"challenge -> {status} nonce={'yes' if nonce else 'no'} {ms}ms")
            if not nonce:
                print(j)
                return 1
            proof = hmac.new(password.encode(), (LOGIN_CONTEXT + nonce).encode(), hashlib.sha256).hexdigest()
            status, j, _, ms = c.call("POST", "/api/login", {"nonce": nonce, "proof": proof})
            print(f"{cmd} -> {status} {j} session={'yes' if c.cookie else 'no'} {ms}ms")
            # A replayed proof must not work.
            if cmd == "login":
                replay = Client(args.host, args.port)
                status, j, _, _ = replay.call("POST", "/api/login", {"nonce": nonce, "proof": proof})
                print(f"replayed proof -> {status} {j.get('error') if j else ''}")
        elif cmd == "state":
            status, j, _, ms = c.call("GET", "/api/state")
            if status != 200:
                print(f"state -> {status} {j}")
                continue
            keep = {k: j.get(k) for k in ("via", "hotspot", "local", "step", "fault", "complete", "restart_in",
                                          "can_finish", "finishing", "backup", "consent", "start_refused",
                                          "operator", "settings_error")}
            keep["wifi"] = {k: j["wifi"].get(k) for k in ("status", "ssid", "ip", "url", "failure")}
            keep["scan"] = {"running": j["scan"]["running"], "error": j["scan"]["error"],
                            "networks": len(j["scan"]["networks"])}
            keep["wallet"] = j["wallet"]
            keep["chain"] = j["chain"]
            print(f"state -> {status} {ms}ms {json.dumps(keep)}")
        elif cmd == "page":
            status, _, raw, ms = c.call("GET", "/", setup_header=False)
            print(f"page -> {status} {len(raw)} bytes {ms}ms")
        elif cmd in ("start", "scan", "finish", "cancel"):
            status, j, _, ms = c.call("POST", f"/api/{cmd}", {})
            print(f"{cmd} -> {status} {j} {ms}ms")
        elif cmd == "backup":
            status, j, _, ms = c.call("POST", "/api/backup", {"confirm": "show-backup-key"})
            print(f"backup -> {status} {'KEY RETURNED' if j and 'key' in j else j}")
        elif cmd == "qr":
            status, _, raw, ms = c.call("GET", "/wallet.svg", setup_header=False)
            print(f"wallet.svg -> {status} {len(raw)} bytes {ms}ms")
        elif cmd.startswith("sleep"):
            time.sleep(float(cmd[5:] or 5))
        else:
            print(f"unknown command {cmd}")
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
