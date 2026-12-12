import asyncio
import os
import re
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from urllib.parse import urlencode

import main
import webapp


class ASGIClient:
    """Small standard-library ASGI client so integration tests need no HTTP dependency."""
    def __init__(self):
        self.cookies = {}

    def request(self, method, path, data=None):
        body = urlencode(data or {}).encode()
        headers = [(b"host", b"testserver")]
        if body:
            headers.append((b"content-type", b"application/x-www-form-urlencoded"))
        if self.cookies:
            cookie = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
            headers.append((b"cookie", cookie.encode()))
        parsed = path.split("?", 1)
        sent = False
        messages = []

        async def receive():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}

        async def send(message):
            messages.append(message)

        scope = {
            "type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"},
            "http_version": "1.1", "method": method, "scheme": "http",
            "path": parsed[0], "raw_path": parsed[0].encode(),
            "query_string": parsed[1].encode() if len(parsed) > 1 else b"",
            "root_path": "", "headers": headers, "client": ("127.0.0.1", 50000),
            "server": ("testserver", 80), "state": {},
        }
        asyncio.run(main.app(scope, receive, send))
        start = next(item for item in messages if item["type"] == "http.response.start")
        response_body = b"".join(item.get("body", b"") for item in messages if item["type"] == "http.response.body")
        response_headers = dict(start["headers"])
        for key, value in start["headers"]:
            if key.lower() == b"set-cookie":
                jar = SimpleCookie()
                jar.load(value.decode())
                for name, morsel in jar.items():
                    if morsel.value:
                        self.cookies[name] = morsel.value
                    else:
                        self.cookies.pop(name, None)
        return start["status"], response_headers, response_body.decode(errors="replace")


def csrf_from(html):
    match = re.search(r'name="csrf" value="([^"]+)"', html)
    if not match:
        raise AssertionError("CSRF field missing from form")
    return match.group(1)


class WebBookingFlowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.old_db_path = os.environ.get("DB_PATH")
        os.environ["DB_PATH"] = os.path.join(cls.temp.name, "newbron-test.db")
        main.DB_PATH = os.environ["DB_PATH"]
        main.init_db()
        webapp.init_webapp()

    @classmethod
    def tearDownClass(cls):
        if cls.old_db_path is None:
            os.environ.pop("DB_PATH", None)
        else:
            os.environ["DB_PATH"] = cls.old_db_path
        main.DB_PATH = cls.old_db_path or "bot.db"
        cls.temp.cleanup()

    def login(self, client, email, password):
        status, _, page = client.request("GET", "/login")
        self.assertEqual(status, 200)
        csrf = csrf_from(page)
        status, headers, _ = client.request("POST", "/login", {
            "email": email, "password": password, "csrf": csrf,
        })
        self.assertEqual(status, 303)
        self.assertIn(b"location", headers)
        return client.request("GET", headers[b"location"].decode())

    def register(self, client, name, email):
        status, _, page = client.request("GET", "/register")
        self.assertEqual(status, 200)
        csrf = csrf_from(page)
        status, headers, _ = client.request("POST", "/register", {
            "name": name, "email": email, "password": "password-123", "csrf": csrf,
        })
        self.assertEqual(status, 303)
        return headers

    def test_cancelled_booking_is_reopened_and_only_one_customer_wins(self):
        admin = ASGIClient()
        status, _, admin_page = self.login(
            admin, os.getenv("WEB_ADMIN_USER", "admin"), os.environ["WEB_ADMIN_PASSWORD"]
        )
        self.assertEqual(status, 200)
        self.assertIn("Admin panel", admin_page)
        csrf = csrf_from(admin_page)
        status, headers, _ = admin.request("POST", "/admin/providers", {
            "business": "NewBron Salon", "email": "salon@example.test",
            "password": "salon-password", "csrf": csrf,
        })
        self.assertEqual(status, 303)
        self.assertEqual(headers[b"location"], b"/admin?notice=provider_created")

        provider = ASGIClient()
        status, _, provider_page = self.login(provider, "salon@example.test", "salon-password")
        self.assertEqual(status, 200)
        self.assertIn("Xizmat paneli", provider_page)
        slot_time = (datetime.now(timezone(timedelta(hours=5))) + timedelta(days=2)).replace(second=0, microsecond=0)
        csrf = csrf_from(provider_page)
        status, headers, _ = provider.request("POST", "/provider/slots", {
            "service": "Soch olish", "starts_at": slot_time.strftime("%Y-%m-%dT%H:%M"),
            "price": "80000", "csrf": csrf,
        })
        self.assertEqual(status, 303)
        self.assertEqual(headers[b"location"], b"/provider?notice=created")
        with webapp.db() as conn:
            slot_id = conn.execute("SELECT id FROM slots WHERE service='Soch olish'").fetchone()[0]

        customer1 = ASGIClient()
        self.register(customer1, "Mijoz Bir", "one@example.test")
        status, _, home = customer1.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("Soch olish", home)
        self.assertIn(f"/book/{slot_id}", home)
        status, headers, _ = customer1.request("POST", f"/book/{slot_id}", {"csrf": customer1.cookies[webapp.CSRF_NAME]})
        self.assertEqual(status, 303)
        with webapp.db() as conn:
            booking_id = conn.execute("SELECT id FROM bookings WHERE status='confirmed'").fetchone()[0]
        status, _, my_page = customer1.request("GET", "/my")
        self.assertEqual(status, 200)
        self.assertIn("Soch olish", my_page)
        status, _, _ = customer1.request("POST", f"/cancel/{booking_id}", {"csrf": csrf_from(my_page)})
        self.assertEqual(status, 303)
        status, _, root_after_cancel = customer1.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("Yangi bo'shagan vaqt", root_after_cancel)
        with webapp.db() as conn:
            published = conn.execute("SELECT COUNT(*) FROM announcements WHERE slot_id=?", (slot_id,)).fetchone()[0]
        self.assertEqual(published, 1)

        customer2 = ASGIClient()
        self.register(customer2, "Mijoz Ikki", "two@example.test")
        csrf2 = customer2.cookies[webapp.CSRF_NAME]

        def race(client, csrf_token):
            return client.request("POST", f"/book/{slot_id}", {"csrf": csrf_token})[0]

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda args: race(*args), [(customer1, customer1.cookies[webapp.CSRF_NAME]), (customer2, csrf2)]))
        self.assertEqual(results, [303, 303])
        with webapp.db() as conn:
            active = conn.execute("SELECT COUNT(*) FROM bookings WHERE slot_id=? AND status='confirmed'", (slot_id,)).fetchone()[0]
            state = conn.execute("SELECT status FROM slots WHERE id=?", (slot_id,)).fetchone()[0]
        self.assertEqual(active, 1)
        self.assertEqual(state, "booked")

    def test_signup_requires_csrf_and_rejects_weak_password(self):
        client = ASGIClient()
        status, _, page = client.request("GET", "/register")
        self.assertEqual(status, 200)
        status, _, csrf_page = client.request("POST", "/register", {
            "name": "Weak Pass", "email": "weak@example.test", "password": "password-123",
        })
        self.assertEqual(status, 200)
        self.assertIn("Sahifani yangilang", csrf_page)
        status, _, _ = client.request("POST", "/register", {
            "name": "Weak Pass", "email": "weak@example.test", "password": "123", "csrf": csrf_from(page),
        })
        self.assertEqual(status, 200)
        self.assertIn("parol kamida 8", _)


if __name__ == "__main__":
    unittest.main()
