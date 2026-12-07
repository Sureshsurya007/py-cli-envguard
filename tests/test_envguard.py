import unittest
from envguard import validate_env


class TestEnvGuard(unittest.TestCase):
    def test_valid_env_passes(self) -> None:
        res = validate_env("PORT=8080\nDB_URL=postgres://localhost/app\n", ["PORT", "DB_URL"])
        self.assertTrue(res.ok)

    def test_missing_and_secret_leak_detected(self) -> None:
        res = validate_env("PORT=\nAWS=AKIA1234567890ABCDEF\n", ["PORT", "DB_URL"])
        self.assertFalse(res.ok)
        self.assertEqual(res.missing_keys, ["DB_URL"])
        self.assertEqual(res.empty_keys, ["PORT"])
        self.assertEqual(res.leaked_secrets, [("AWS", "AWS_ACCESS_KEY")])


if __name__ == "__main__":
    unittest.main()
