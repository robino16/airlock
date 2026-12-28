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
    def check(self, days=30, weekly=50_000_000, name="x", notes=(), withdrawn=False, first_days=1000, osv=([], [])):
        now = datetime.now(timezone.utc)
        releases = {"0.1.0": (now - timedelta(days=first_days), False, []), "1.0.0": (now - timedelta(days=days), withdrawn, list(notes))}
        with mock.patch.object(package_info, "REGISTRIES", {"npm": lambda _: (releases, None, lambda: weekly)}), \
                mock.patch.object(package_info, "advisories", return_value=osv):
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
        with mock.patch.object(package_info, "REGISTRIES", {"npm": mock.Mock(side_effect=OSError("offline"))}), \
                mock.patch.object(package_info, "advisories", return_value=([], [])):
            self.assertIn("lookup failed", problems("npm", "x", "1.0.0")[0])
        with mock.patch.object(package_info, "advisories", side_effect=OSError("osv offline")):
            self.assertIn("lookup failed", problems("npm", "x", "1.0.0")[0])

    def test_advisories(self):
        self.assertIn("GHSA-1", self.check(osv=([], ["GHSA-1"]))[0])
        self.assertEqual(self.check(osv=(["MAL-1"], [])), ["KNOWN MALWARE (MAL-1)"])
        # Registries remove malware, so a failed registry lookup must not hide it
        with mock.patch.object(package_info, "REGISTRIES", {"npm": mock.Mock(side_effect=OSError("404"))}), \
                mock.patch.object(package_info, "advisories", return_value=(["MAL-1"], [])):
            self.assertIn("KNOWN MALWARE", problems("npm", "x", "1.0.0")[0])

    def test_reads_osv_ids(self):
        found = {"vulns": [{"id": "MAL-2025-1"}, {"id": "GHSA-a", "aliases": ["MAL-2025-2"]}, {"id": "GHSA-b", "aliases": ["CVE-1"]}]}
        with mock.patch.object(package_info, "get", return_value=found) as get:
            self.assertEqual(package_info.advisories("pypi", "x", "1.0"), (["MAL-2025-1", "GHSA-a"], ["GHSA-b"]))
            self.assertEqual(get.call_args.args[1]["package"]["ecosystem"], "PyPI")
        with mock.patch.object(package_info, "get", return_value={}):
            self.assertEqual(package_info.advisories("cargo", "x", "1.0.0"), ([], []))


if __name__ == "__main__":
    unittest.main()
