import unittest

from cert_watch.model import load
from cert_watch.rules import audit


class TestMessy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.findings = audit(load("examples/certs_messy.json"))

    def _rule(self, rule):
        return [f for f in self.findings if f.rule == rule]

    def test_expired_is_critical(self):
        f = self._rule("CEW001")
        self.assertEqual(len(f), 1)
        self.assertIn("api-gateway-cert", f[0].message)
        self.assertIn("18 day", f[0].message)

    def test_expiring_soon_is_high(self):
        f = self._rule("CEW002")
        self.assertEqual(len(f), 1)
        self.assertIn("shop-tls", f[0].message)

    def test_expiring_later_is_medium(self):
        f = self._rule("CEW003")
        self.assertEqual(len(f), 1)
        self.assertIn("docs-tls", f[0].message)

    def test_missing_alarm_flagged(self):
        f = self._rule("CEW004")
        self.assertEqual(len(f), 1)

    def test_unattached_is_low(self):
        f = self._rule("CEW005")
        self.assertEqual(len(f), 1)
        self.assertIn("old-sandbox-cert", f[0].message)

    def test_auto_renewal_skipped(self):
        self.assertFalse(any("internal-ca-bundle" in f.message
                             for f in self.findings))

    def test_sorted_critical_first(self):
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        keys = [order[f.severity] for f in self.findings]
        self.assertEqual(keys, sorted(keys))

    def test_total_count(self):
        self.assertEqual(len(self.findings), 5)


class TestBoundaries(unittest.TestCase):
    def _audit_one(self, not_after, **kw):
        from datetime import date
        cert = {"name": "c", "not_after": date.fromisoformat(not_after),
                "attached_to": ["lb"], "renews_automatically": False}
        cert.update(kw)
        return audit({"today": date(2026, 11, 30),
                      "expiry_alarm_wired": True, "certs": [cert]})

    def test_day_14_is_high(self):
        f = self._audit_one("2026-12-14")
        self.assertEqual([x.rule for x in f], ["CEW002"])

    def test_day_15_is_medium(self):
        f = self._audit_one("2026-12-15")
        self.assertEqual([x.rule for x in f], ["CEW003"])

    def test_expiry_today_is_critical(self):
        # not_after < today only when strictly past; expiry day itself
        # (days == 0) is treated as expiring-now HIGH, not expired.
        f = self._audit_one("2026-11-30")
        self.assertEqual([x.rule for x in f], ["CEW002"])

    def test_auto_renew_no_finding(self):
        self.assertEqual(self._audit_one("2026-12-01",
                                         renews_automatically=True), [])


class TestClean(unittest.TestCase):
    def test_clean_export_has_no_findings(self):
        self.assertEqual(audit(load("examples/certs_clean.json")), [])


if __name__ == "__main__":
    unittest.main()
