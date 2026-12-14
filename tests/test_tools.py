"""阶段 2 单测:3 个调查工具(纯函数,零外部依赖)。"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.tools.ip_reputation import check_ip_reputation  # noqa: E402
from src.tools.knowledge import search_security_knowledge  # noqa: E402
from src.tools.login_pattern import analyze_login_pattern  # noqa: E402

EVIDENCE = {
    "total_failures": 16,
    "max_failures_in_window": 8,
    "window_seconds": 300,
    "distinct_users": ["baduser"],
    "invalid_user_count": 16,
    "successful_logins": 0,
    "successful_logins_after_failure": [],
}


class TestIpReputation(unittest.TestCase):
    def test_known_internal(self):
        r = check_ip_reputation("192.168.31.128")
        self.assertTrue(r["valid"])
        self.assertTrue(r["known"])
        self.assertEqual(r["category"], "internal")
        self.assertEqual(r["source"], "simulated")
        self.assertEqual(r["evidence_key"], "reputation:192.168.31.128")

    def test_reserved_example_marked(self):
        r = check_ip_reputation("198.51.100.23")
        self.assertTrue(r["known"])
        self.assertEqual(r["threat"], "high")
        self.assertTrue(r["reserved_example"])
        self.assertEqual(r["source"], "simulated")

    def test_miss_public_no_fabrication(self):
        r = check_ip_reputation("8.8.8.8")
        self.assertTrue(r["valid"])
        self.assertFalse(r["known"])
        self.assertIsNone(r["threat"])
        self.assertEqual(r["address_scope"], "public")
        self.assertIn("未命中", r["note"])

    def test_private_miss_scope(self):
        r = check_ip_reputation("10.0.0.1")
        self.assertFalse(r["known"])
        self.assertEqual(r["address_scope"], "rfc1918")

    def test_invalid_ip(self):
        r = check_ip_reputation("999.1.1.1")
        self.assertFalse(r["valid"])
        self.assertFalse(r["known"])

    def test_documentation_scope(self):
        r = check_ip_reputation("203.0.113.7")
        self.assertEqual(r["address_scope"], "documentation")

    def test_loopback_scope(self):
        self.assertEqual(check_ip_reputation("127.0.0.1")["address_scope"], "loopback")

    def test_rfc1918_scope(self):
        self.assertEqual(check_ip_reputation("192.168.31.128")["address_scope"], "rfc1918")


class TestKnowledge(unittest.TestCase):
    def test_bruteforce_query_hits(self):
        r = search_security_knowledge("ssh 暴力破解 封禁")
        ids = [h["id"] for h in r["hits"]]
        self.assertTrue(r["hits"])
        self.assertIn("kb-ssh-bruteforce", ids)
        self.assertTrue(all(h["evidence_key"].startswith("kb:") for h in r["hits"]))

    def test_miss_query(self):
        r = search_security_knowledge("量子纠缠 星际旅行")
        self.assertEqual(r["hits"], [])
        self.assertIn("未命中", r["note"])

    def test_empty_query(self):
        r = search_security_knowledge("   ")
        self.assertEqual(r["hits"], [])

    def test_top_k_respected(self):
        r = search_security_knowledge("ssh fail2ban hardening 加固", top_k=2)
        self.assertLessEqual(len(r["hits"]), 2)


class TestLoginPattern(unittest.TestCase):
    def test_metrics_from_upstream_evidence(self):
        r = analyze_login_pattern(EVIDENCE)
        self.assertEqual(r["basis"], "upstream_alert_evidence")
        self.assertEqual(r["metrics"]["max_failures_in_window"], 8)
        self.assertEqual(r["metrics"]["failure_rate_per_min"], 1.6)
        self.assertEqual(r["metrics"]["distinct_user_count"], 1)
        self.assertFalse(r["metrics"]["success_after_failure"])
        self.assertIn("login:max_failures_in_window", r["evidence_keys"])

    def test_success_after_failure_flag(self):
        ev = dict(EVIDENCE, successful_logins_after_failure=["yun"], successful_logins=1)
        r = analyze_login_pattern(ev)
        self.assertTrue(r["metrics"]["success_after_failure"])
        self.assertIn("login:success_after_failure", r["evidence_keys"])

    def test_missing_evidence_unavailable(self):
        r = analyze_login_pattern({})
        self.assertEqual(r["basis"], "unavailable")
        self.assertEqual(r["metrics"], {})
        self.assertIn("未提供", r["note"])

    def test_non_dict_evidence(self):
        r = analyze_login_pattern(None)
        self.assertEqual(r["basis"], "unavailable")

    def test_non_positive_window_no_rate(self):
        for w in (0, -300, None, "y"):
            r = analyze_login_pattern(dict(EVIDENCE, window_seconds=w))
            self.assertIsNone(r["metrics"]["failure_rate_per_min"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
