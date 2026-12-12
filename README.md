# NewBron

NewBron is a responsive booking web app for salons, clinics, auto services, and other appointment-based businesses. It shares the existing SQLite database with the optional Telegram bot.

## Run

1. Install packages: `pip install -r requirements.txt`
2. Set `BOT_TOKEN` in `.env` if you also want the Telegram bot. Web admin credentials are configured with `WEB_ADMIN_USER`, `WEB_ADMIN_PASSWORD`, and `SESSION_SECRET`.
3. Start the app: `python main.py`
4. Open <http://127.0.0.1:8000>.

To run only the web app in PowerShell, use `$env:RUN_TELEGRAM_BOT='0'; python main.py`. The Telegram bot starts by default when `BOT_TOKEN` is configured.

## HTTPS deploy and Telegram Mini App

`render.yaml` defines a Render web service, health check, environment secrets, and a persistent disk for SQLite. Connect the GitHub repository to Render as a Blueprint and provide `BOT_TOKEN` when prompted. The service uses Render's HTTPS URL (`RENDER_EXTERNAL_URL`); when the bot starts, it sets that URL as the Telegram chat menu Web App and adds an Open Web App button to `/start` replies. The web page loads Telegram's official Mini App JavaScript SDK.

The Blueprint uses a paid service plan because Render's free web services do not support persistent disks. A persistent disk keeps customer accounts and bookings across restarts and deploys. GitHub Pages alone cannot run this FastAPI backend.

## Roles

- **Admin:** sign in with the web admin credentials; create provider accounts, review bookings and released time slots, and close open slots.
- **Service provider:** sign in with the email and password created by the admin; publish future time slots and cancel bookings.
- **Customer:** create an account, book an open time, and cancel their own booking.

Cancelled future bookings automatically reopen their time slot. The slot appears on the public booking page and is marked as newly available. The page refreshes open slots every 12 seconds. Booking uses a SQLite write transaction, so only one customer can claim an open slot.

## Tests

Run the web integration tests with `python -m unittest discover -s tests -v`.
