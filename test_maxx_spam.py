"""MAXX Pro spam guard tests.

Run: python3 test_maxx_spam.py
Mail sending is stubbed. Do not POST these samples to the live endpoint.
"""
import json
import os
import unittest
from unittest.mock import patch

import spam_filter as sf

CLIENTS = {c["id"]: c for c in json.load(open(os.path.join(os.path.dirname(__file__), "clients.json")))}
MAXX = CLIENTS["maxx-pro"]
PAA = CLIENTS["palmetto-ai"]
BERNARD = CLIENTS["bernard-cleaning"]

REDIRECT = "https://forms.palmettoaiautomation.com/health"


def maxx_form(**overrides):
    data = {
        "client_id": "maxx-pro",
        "fname": "Maria",
        "lname": "Lopez",
        "phone": "(803) 555-0142",
        "email": "maria.lopez@example.com",
        "service": "interior",
        "message": "need a quote for painting",
        "_redirect": REDIRECT,
        "_honeypot": "",
    }
    data.update(overrides)
    return data


def fields_of(data):
    skip = {"client_id", "_redirect", "_honeypot", "_t"}
    return {k: v for k, v in data.items() if k not in skip and str(v).strip()}


def reasons_for(data, client):
    fields = fields_of(data)
    reasons = sf.base_reasons(data, fields)
    if client.get("strict"):
        reasons += sf.strict_reasons(data, fields, client)
    if client.get("guard") == "maxx-estimate":
        reasons += sf.maxx_reasons(data, fields)
    return reasons


LEADS = [
    ("short English", maxx_form(message="need a quote for painting")),
    ("Spanish", maxx_form(
        fname="Ana", lname="García", email="ana.garcia@example.com",
        message="Hola, necesito pintar mi casa en Columbia",
    )),
    ("Spanish price question with the job", maxx_form(
        fname="Luis", lname="Hernandez",
        message="Hola, quería saber tu precio para pintar la sala",
    )),
    ("empty email", maxx_form(email="")),
    ("empty message", maxx_form(message="")),
    ("empty email and message", maxx_form(email="", message="")),
    ("asks for a price with the job", maxx_form(
        message="Hi, I wanted to know your price for painting my deck",
    )),
    ("found you on Google", maxx_form(
        fname="James", lname="Carter", service="exterior",
        message="I found you on Google. Can you give me a quick call about exterior paint?",
    )),
    ("fence repair", maxx_form(
        fname="Priya", lname="Shah", service="fences", phone="8032501193",
        email="", message="Need a couple of fence boards replaced after the storm.",
    )),
]

SPAM = [
    ("Robertjak fname + Spanish price bot", maxx_form(
        fname="Robertjak", lname="Bot", email="random.one@example.com",
        message="Hola, quería saber tu precio..",
    )),
    ("Robertjak name field", {
        "client_id": "maxx-pro",
        "name": "Robertjak",
        "email": "random.two@example.com",
        "message": "Hi, I wanted to know your price.",
        "_redirect": REDIRECT,
    }),
    ("Latin-script price bot, ordinary name", maxx_form(
        fname="John", lname="Smith",
        message="Hej, jeg ønskede at kende din pris.",
    )),
    ("lead-gen pitch", maxx_form(
        fname="Megan", lname="Draper", email="megan@example.com",
        message="We offer lead generation for painting contractors. I can get you more jobs this month.",
    )),
    ("proxy vendor", maxx_form(
        fname="Alex", lname="Nguyen", email="alex@example.com",
        message="Buy residential proxies and a B2B database of contractor emails.",
    )),
    ("direct POST missing form fields", {
        "client_id": "maxx-pro",
        "email": "spam@example.com",
        "message": "Need pricing for SEO",
        "_redirect": REDIRECT,
    }),
    ("honeypot filled", maxx_form(_honeypot="http://spam.test")),
    ("link in first name", maxx_form(fname="https://spam.test", lname="User")),
    ("unknown service", maxx_form(service="seo-backlinks")),
    ("junk phone", maxx_form(phone="123")),
    ("non-latin price bot", maxx_form(
        fname="Robertjak", lname="K",
        message="Hi, მინდოდა ვიცოდე თქვენი ფასი.",
    )),
]


class MaxxGuardTests(unittest.TestCase):
    def test_maxx_has_guard_and_others_do_not(self):
        self.assertEqual(MAXX.get("guard"), "maxx-estimate")
        self.assertFalse(MAXX.get("strict"))
        self.assertFalse(MAXX.get("require_token"))
        self.assertNotEqual(PAA.get("guard"), "maxx-estimate")
        self.assertNotEqual(BERNARD.get("guard"), "maxx-estimate")
        self.assertEqual(MAXX["email"], "Maxx@Maxxprollc.com")
        self.assertEqual(MAXX["cc"], "maxxprollc@gmail.com")

    def test_real_leads_pass(self):
        for label, data in LEADS:
            with self.subTest(label=label):
                self.assertEqual(reasons_for(data, MAXX), [], label)

    def test_spam_blocked(self):
        for label, data in SPAM:
            with self.subTest(label=label):
                self.assertTrue(reasons_for(data, MAXX), label)

    def test_bernard_unchanged_by_maxx_guard(self):
        # Bernard does not send fname/lname. The maxx guard must not run.
        data = {
            "client_id": "bernard-cleaning",
            "name": "Pat",
            "email": "pat@example.com",
            "message": "Need a quote for office cleaning",
        }
        self.assertEqual(reasons_for(data, BERNARD), [])
        self.assertEqual(sf.maxx_reasons(data, fields_of(data))[:1], ["missing form fields: fname, lname, phone, service"])

    def test_paa_spanish_still_uses_strict_not_maxx(self):
        data = {"name": "Ana", "email": "a@example.com", "message": "Hola, necesito pintar mi casa en Columbia"}
        self.assertNotEqual(reasons_for({**data, "_t": "x"}, PAA), [])
        self.assertNotIn("missing form fields: fname, lname, phone, service", reasons_for(data, PAA))


class SubmitContractTests(unittest.TestCase):
    def setUp(self):
        import app as forms_app
        self.forms_app = forms_app
        self.client = forms_app.app.test_client()
        sf._hits.clear()
        self.sent = []

        def fake_send(message):
            self.sent.append(message)
            return {"id": "stub"}

        self.send_patch = patch.object(forms_app.resend.Emails, "send", side_effect=fake_send)
        self.send_patch.start()

    def tearDown(self):
        self.send_patch.stop()
        sf._hits.clear()

    def post(self, data, ip):
        return self.client.post("/submit", data=data, headers={"CF-Connecting-IP": ip})

    def test_real_lead_still_emails_maxx_and_cc(self):
        res = self.post(maxx_form(email="", message="need a quote for painting"), "203.0.113.10")
        self.assertEqual(res.status_code, 302)
        self.assertEqual(res.headers["Location"], REDIRECT)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.sent[0]["to"], "Maxx@Maxxprollc.com")
        self.assertEqual(self.sent[0]["cc"], "maxxprollc@gmail.com")
        self.assertIn("Maria", self.sent[0]["html"])
        self.assertIn("need a quote for painting", self.sent[0]["html"])

    def test_spanish_lead_is_emailed(self):
        res = self.post(maxx_form(
            fname="Ana", lname="García",
            message="Hola, necesito un presupuesto para pintar",
        ), "203.0.113.11")
        self.assertEqual(res.status_code, 302)
        self.assertEqual(len(self.sent), 1)

    def test_blocked_spam_looks_like_success_and_does_not_email(self):
        with self.assertLogs(self.forms_app.app.logger, level="WARNING") as captured:
            res = self.post(maxx_form(
                fname="Robertjak", lname="Bot",
                message="Hola, quería saber tu precio..",
            ), "203.0.113.12")
        self.assertEqual(res.status_code, 302)
        self.assertEqual(res.headers["Location"], REDIRECT)
        self.assertEqual(self.sent, [])
        joined = "\n".join(captured.output)
        self.assertIn("Spam blocked [maxx-pro]", joined)
        self.assertIn("recover=", joined)
        self.assertIn("Robertjak", joined)

    def test_bernard_lead_still_sends_without_maxx_fields(self):
        res = self.post({
            "client_id": "bernard-cleaning",
            "name": "Pat",
            "email": "pat@example.com",
            "message": "Need a quote for office cleaning",
            "_redirect": REDIRECT,
        }, "203.0.113.13")
        self.assertEqual(res.status_code, 302)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.sent[0]["to"], "Bernardcommclean@gmail.com")
        self.assertNotIn("cc", self.sent[0])

    def test_unknown_client_still_400(self):
        res = self.post({"client_id": "nope", "_redirect": REDIRECT}, "203.0.113.14")
        self.assertEqual(res.status_code, 400)
        self.assertEqual(self.sent, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
