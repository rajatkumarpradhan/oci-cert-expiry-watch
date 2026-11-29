import json
import os
import tempfile
import unittest

from cert_watch.model import ModelError, load


def _write(payload):
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w") as fh:
        json.dump(payload, fh)
    return path


class TestLoad(unittest.TestCase):
    def test_load_ok(self):
        doc = load("examples/certs_messy.json")
        self.assertEqual(len(doc["certs"]), 5)
        self.assertEqual(doc["today"].isoformat(), "2026-11-30")

    def test_rejects_missing_file(self):
        with self.assertRaises(ModelError):
            load("/no/such.json")

    def test_rejects_bad_json(self):
        fd, path = tempfile.mkstemp(suffix=".json")
        os.write(fd, b"{nope")
        os.close(fd)
        with self.assertRaises(ModelError):
            load(path)

    def test_rejects_missing_certs(self):
        with self.assertRaises(ModelError):
            load(_write({"today": "2026-11-30"}))

    def test_rejects_bad_date(self):
        with self.assertRaises(ModelError):
            load(_write({"today": "2026-11-30", "certs": [
                {"name": "c", "not_after": "Dec 1", "attached_to": ["x"]}]}))

    def test_rejects_missing_today(self):
        with self.assertRaises(ModelError):
            load(_write({"certs": []}))

    def test_rejects_bad_attached_to(self):
        with self.assertRaises(ModelError):
            load(_write({"today": "2026-11-30", "certs": [
                {"name": "c", "not_after": "2027-01-01",
                 "attached_to": "lb"}]}))


if __name__ == "__main__":
    unittest.main()
