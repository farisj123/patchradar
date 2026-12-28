# PatchRadar — Device Patch & Security Compliance

<p><img src="static/logo.svg" alt="PatchRadar logo" width="96" height="96"></p>

© 2026 Faris Ali Javed. All rights reserved.

PatchRadar helps IT teams see unpatched, unprotected devices before attackers do. It scores each device 0–100 for patch and security risk, explains why, and queues remediation by risk.

## Features
- AI risk scoring: missing critical/important updates, days since patch check, disk encryption, antivirus/EDR, firewall, local admin, internet exposure, unsupported OS
- Compliance queue sorted by risk, remediation SLA by level (Critical 1 day, High 3, Medium 7, Low 30)
- Separate sign-up / sign-in / forgot-password, already-registered guard, 30-day session, PBKDF2 password hashing
- Only IT admin/agent can start/remediate/retire; duplicate open device records blocked
- Audit trail (admin/agent only), in-app notifications, Brevo email updates to registered email (demo/test recipients are filtered and never sent to Brevo)
- Health endpoint: `GET /api/health` (also `/health`)
- Real statistics, mobile + desktop design

## Demo accounts (labelled demo data)
- User: demo@patchradar.app / DemoUser2026!
- IT admin: admin@patchradar.app / DemoAdmin2026!

## Run
`python app.py` (stdlib only). Env: `PORT`, `ADMIN_EMAILS`, `BREVO_API_KEY`, `BREVO_SENDER_EMAIL`, `SECURE_COOKIES=1`.

## Honest limits
Device data is entered/assessed in the app; no live Intune/SCCM tenant is connected. Free Render SQLite can reset on redeploy.
