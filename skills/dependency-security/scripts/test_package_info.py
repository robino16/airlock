"""Run: python3 skills/dependency-security/scripts/test_package_info.py"""

import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

import package_info
from package_info import newest, problems


def day(number):
    return datetime(2026, 1, number, tzinfo=timezone.utc)


class NewestTest(unittest.TestCase):
    def test_skips_new_withdrawn_and_prerelease(self):
        releases = {
            "1.9.0": (day(1), False, []),
            "1.10.0": (day(2), False, []),
            "1.11.0": (day(3), True, []),
            "2.0.0-beta.1": (day(4), False, []),
            "2.0.0rc1": (day(4), False, []),
            "2.0.0": (day(20), False, []),
        }
        self.assertEqual(newest(releases, day(10)), "1.10.0")
        self.assertEqual(newest(releases, day(20)), "2.0.0")

    def test_nothing_old_enough(self):
        self.assertIsNone(newest({"1.0.0": (day(9), False, [])}, day(8)))


class ProblemsTest(unittest.TestCase):
    def check(self, days=30, weekly=50_000_000, name="x", notes=(), withdrawn=False, first_days=1000):
        now = datetime.now(timezone.utc)
        releases = {"0.1.0": (now - timedelta(days=first_days), False, []), "1.0.0": (now - timedelta(days=days), withdrawn, list(notes))}
        with mock.patch.object(package_info, "REGISTRIES", {"npm": lambda _: (releases, None, lambda: weekly)}):
            return problems("npm", name, "1.0.0")

    def test_rules(self):
        self.assertEqual(self.check(), [])
        self.assertEqual(self.check(days=7.01, weekly=1_000_000), [])
        self.assertEqual(self.check(weekly=484_348, name="create-next-app", first_days=30), [])
        self.assertIn("less than 7 days", self.check(days=6.9)[0])
        self.assertIn("less than 7 days", self.check(days=1, name="create-next-app")[0])
        self.assertIn("999,999", self.check(weekly=999_999)[0])
        self.assertIn("30,354", self.check(weekly=30_354)[0])
        self.assertTrue(self.check(withdrawn=True))
        self.assertTrue(self.check(notes=["deprecated: use y"]))

    def test_young_project_asks(self):
        self.assertIn("less than a year", self.check(first_days=300, days=30)[0])
        self.assertEqual(self.check(first_days=366, days=30), [])

    def test_failed_lookup_is_a_problem(self):
        with mock.patch.object(package_info, "REGISTRIES", {"npm": mock.Mock(side_effect=OSError("offline"))}):
            self.assertIn("lookup failed", problems("npm", "x", "1.0.0")[0])


if __name__ == "__main__":
    unittest.main()
