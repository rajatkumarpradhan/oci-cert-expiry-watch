import io
import unittest

from cert_watch.cli import main, run_all


class TestCli(unittest.TestCase):
    def test_messy_exit_2(self):
        buf = io.StringIO()
        code = run_all("examples/certs_messy.json", out=buf)
        self.assertEqual(code, 2)
        self.assertIn("CEW001", buf.getvalue())
        self.assertIn("CEW002", buf.getvalue())

    def test_clean_exit_0(self):
        buf = io.StringIO()
        code = run_all("examples/certs_clean.json", out=buf)
        self.assertEqual(code, 0)
        self.assertIn("exit code 0", buf.getvalue())

    def test_usage_exit_3(self):
        self.assertEqual(main([]), 3)

    def test_error_exit_3(self):
        self.assertEqual(main(["run-all", "/no/such.json"]), 3)


if __name__ == "__main__":
    unittest.main()
