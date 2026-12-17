# !SONET auth server

KeyAuth-style licensing: register with a key, login, HWID bind, expiry, sessions.
Stdlib only — no dependencies. SQLite for storage.

## Deploy on Railway

1. Push this folder to a GitHub repo (or use `railway up` from this folder).
2. Railway → **New Project → Deploy from GitHub repo** → pick the repo.
   Railway reads `railway.json` and builds the `Dockerfile` automatically.
3. **Variables** tab, add:

   | Variable    | Value                        |
   |-------------|------------------------------|
   | `ADMIN_KEY` | a long random string         |
   | `DB_PATH`   | `/data/sonet_auth.db`        |
   | `SESSION_HOURS` | `72` (optional)          |

4. **Settings → Volumes** → mount a volume at `/data`.
   Without this, the SQLite file is wiped on every redeploy.
5. **Settings → Networking → Generate Domain**. Copy the URL, e.g.
   `https://sonet-auth-production.up.railway.app`.

Test it:

```bash
curl https://YOUR-URL.up.railway.app/api/health
```

## Mint license keys

```bash
export SONET_URL=https://YOUR-URL.up.railway.app
export SONET_ADMIN_KEY=your-admin-key

python admin.py key 30 "sold to dana"
python admin.py keys
python admin.py users
python admin.py revoke SONET-XXXX-XXXX-XXXX-XXXX
python admin.py reset_hwid dana
```

On Windows PowerShell use `$env:SONET_URL="..."` instead of `export`.

## API

| Method | Path               | Body                                     |
|--------|--------------------|------------------------------------------|
| POST   | `/api/register`    | `username, password, key, hwid`          |
| POST   | `/api/login`       | `username, password, hwid`               |
| POST   | `/api/validate`    | `session, hwid`                          |
| POST   | `/api/logout`      | `session`                                |
| GET    | `/api/health`      | —                                        |

Admin routes need the `X-Admin-Key` header: `/api/admin/key`, `/keys`,
`/revoke`, `/users`, `/reset_hwid`, `/ban`.

## Pointing the desktop app at it

In the app, the server URL is read from `SONET_AUTH_URL` (or the
`auth_url` value in `%APPDATA%/.rcsys/identity.json`). Set it to your
Railway domain and registration/login go through the server instead of
the local `users.json`.

## Local test

```bash
set ADMIN_KEY=devkey
python server.py
# then in another shell
set SONET_URL=http://127.0.0.1:8080
set SONET_ADMIN_KEY=devkey
python admin.py key 30 test
```
