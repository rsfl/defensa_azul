import unittest

from defensa_azul.benchmarks import match_benchmark


class BenchmarkMatchTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
