# Gagani Shop License Server (DEMO)

This is a learning/demo server, not suitable for commercial licenses.

## Render test setup
- Create a Web Service from this repository.
- Runtime: Python; Build command: `echo ready`; Start command: `python server.py`.
- Choose the Free plan if offered.
- In Render environment settings, add `GAGANI_ADMIN_TOKEN` with a **random secret at least 32 characters long**. Never put it in GitHub.
- Once deployed, visit `https://YOUR-SERVICE.onrender.com/health`.
- Update the Windows client `client_config.json` with `{"server_url":"https://YOUR-SERVICE.onrender.com"}`.
- Use the existing V3 `admin.py` locally, setting `GAGANI_SERVER_URL` to your HTTPS URL and `GAGANI_ADMIN_TOKEN` to the same secret.

## Critical limitations
- The default database is a SQLite file under `/tmp` and WILL NOT persist reliably on Render Free. Licenses may disappear on restart or redeploy.
- Free instances may sleep, delaying login. Do not sell keys using this prototype.
- For production, use persistent managed storage, authentication hardening, rate limiting, monitoring, and backups.
- Never upload database files, customer keys, or admin secrets to GitHub.
- This service manages application license keys only; it does not spoof hardware identifiers.
