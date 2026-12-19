import unittest

from defensa_azul.benchmarks import benchmark_for_target, match_benchmark


class BenchmarkMatchTests(unittest.TestCase):
    def test_latest_discovery_selects_exact_host_benchmark_without_assessment(self):
        events = [
            {"event_id": "d1", "event_type": "defense.endpoint.discovery", "run_id": "r1",
             "target_id": "host-a", "payload": {"os_family": "linux", "os_name": "ubuntu",
                                                 "os_version": "22.04"}, "integrity": {"sequence": 1}},
            {"event_id": "d2", "event_type": "defense.endpoint.discovery", "run_id": "r2",
             "target_id": "host-a", "payload": {"os_family": "linux", "os_name": "ubuntu",
                                                 "os_version": "24.04"}, "integrity": {"sequence": 2}},
        ]
        latest = benchmark_for_target(events, target_id="host-a")
        self.assertEqual("2.0.0", latest["version"])
        self.assertEqual("not_assessed", latest["assessment_status"])
        self.assertEqual("endpoint_self_reported", latest["source_trust"])
        self.assertEqual("3.0.0", benchmark_for_target(events, target_id="host-a", run_id="r1")["version"])

    def test_exact_ubuntu_and_windows_server_match(self):
        ubuntu = match_benchmark({"os_family": "linux", "os_name": "ubuntu", "os_version": "22.04"})
        windows = match_benchmark({"os_family": "windows", "os_name": "windows_server", "os_version": "2022"})
        self.assertEqual("3.0.0", ubuntu["version"])
        self.assertEqual("5.1.0", windows["version"])
        self.assertEqual("not_assessed", windows["assessment_status"])

    def test_unknown_or_partial_version_is_unmatched(self):
        self.assertIsNone(match_benchmark({"os_family": "linux", "os_name": "ubuntu", "os_version": "22"}))
        self.assertIsNone(match_benchmark({"os_family": "windows", "os_name": "windows", "os_version": "2022"}))
        self.assertIsNone(match_benchmark({"os_family": "windows", "os_name": "ubuntu", "os_version": "22.04"}))

    def test_windows_11_enterprise_requires_explicit_edition(self):
        facts = {"os_family": "windows", "os_name": "windows_desktop", "os_version": "11"}
        self.assertIsNone(match_benchmark(facts))
        self.assertIsNone(match_benchmark({**facts, "os_edition": "pro"}))
        self.assertEqual("5.1.1", match_benchmark({**facts, "os_edition": "enterprise"})["version"])


if __name__ == "__main__":
    unittest.main()
