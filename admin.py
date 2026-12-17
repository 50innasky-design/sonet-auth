"""
Mint license keys against your deployed !SONET auth server.

  set SONET_URL=https://your-app.up.railway.app
  set SONET_ADMIN_KEY=your-admin-key
  python admin.py key 30 "sold to dana"
  python admin.py keys
  python admin.py users
  python admin.py revoke SONET-XXXX-XXXX-XXXX-XXXX
  python admin.py reset_hwid za
"""
import json
import os
import sys
import urllib.request

URL = os.environ.get("SONET_URL", "http://127.0.0.1:8080").rstrip("/")
ADMIN = os.environ.get("SONET_ADMIN_KEY", "")


def post(path, body):
    req = urllib.request.Request(
        URL + path,
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "X-Admin-Key": ADMIN},
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode())


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return
    cmd = args[0]
    if cmd == "key":
        days = int(args[1]) if len(args) > 1 else 30
        note = args[2] if len(args) > 2 else ""
        print(json.dumps(post("/api/admin/key", {"days": days, "note": note}), indent=2))
    elif cmd == "keys":
        print(json.dumps(post("/api/admin/keys", {}), indent=2))
    elif cmd == "users":
        print(json.dumps(post("/api/admin/users", {}), indent=2))
    elif cmd == "revoke":
        print(json.dumps(post("/api/admin/revoke", {"key": args[1]}), indent=2))
    elif cmd == "reset_hwid":
        print(json.dumps(post("/api/admin/reset_hwid", {"username": args[1]}), indent=2))
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
