# 4monkeys-server

The server the 4Monkeys app talks to. Run your own and point the app at it:
**Settings → Server** in the app.

**Setup guide (5 languages): https://www.4monkeys.app/server**

It is a channel with an expiry date, not an archive: it only holds what users
explicitly share (shared outings, invitations, hut replies, Community
profiles, Showcase posts, short share links) for as long as it is needed.
Everything else stays on the phone.

## Quick start

```
python3 -m venv venv
venv/bin/pip install --require-hashes -r requirements.txt
venv/bin/pip install --no-deps -e .
cp .env.example .env        # fill it in: see the guide
venv/bin/uvicorn four_monkeys_api.main:app --host 127.0.0.1 --port 8000
```

Put it behind a reverse proxy with a valid HTTPS certificate: the app only
accepts `https://` addresses. Never set `FOUR_MONKEYS_DEV_MODE` on a reachable
server.

## Tests

```
venv/bin/pip install -e ".[dev]"
venv/bin/python -m pytest
```

Code comments are in Italian. This repository is a copy of the server folder
of the 4Monkeys project, published at each release.

## Licence

MIT, see `LICENSE`.
