# Gym membership system (first stage)
    pip install -r requirements.txt
    export COOKIE_SECURE=false      # local http only
    export SECRET_KEY=change-me-to-a-long-random-string
    python app.py create-admin
    uvicorn app:app --reload        # http://localhost:8000
SQLite is used unless DATABASE_URL is set (see .env.example). Tables are created on start.
Tests: `pip install pytest httpx && pytest`

Tested: expiry dates, role blocking, duplicate members, payment confirmation (SQLite).
Not tested: browser layout, PostgreSQL, scanning the QR code on a phone.
Not built yet: Google Form/Sheets sync, n8n + WhatsApp, Excel/CSV export, charts and reports,
member edit/deactivate, forgot password, landing page, migrations, deployment.
