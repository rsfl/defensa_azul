import json
import tempfile
import unittest
from pathlib import Path

from defensa_azul.cis_local import checks_for, load_index


class LocalCisIndexTests(unittest.TestCase):
    def setUp(self):
        self.index = {"schema_version": 1, "documents": [
            {"title": "CIS Ubuntu Linux 22.04 LTS Benchmark", "version": "3.0.0",
             "source_sha256": "a" * 64, "controls": [
                 {"id": "4.1.3", "page": 471, "summary": "Review the default inbound firewall policy",
                  "topics": ["port_enumeration"]},
             ]},
        ]}

    def test_only_exact_version_and_relevant_topic_are_returned_unassessed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cis-control-index.json"
            path.write_text(json.dumps(self.index), encoding="utf-8")
            loaded = load_index(path)
        reference = {"title": "CIS Ubuntu Linux 22.04 LTS Benchmark", "version": "3.0.0"}
        checks = checks_for(loaded, reference, "port_enumeration")
        self.assertEqual(["4.1.3"], [item["id"] for item in checks])
        self.assertEqual("not_assessed", checks[0]["assessment_status"])
        self.assertEqual([], checks_for(loaded, reference, "web_path_enumeration"))
        self.assertEqual([], checks_for(loaded, {**reference, "version": "2.0.0"}))

    def test_malformed_or_missing_index_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cis-control-index.json"
            self.assertEqual({}, load_index(path))
            bad = json.loads(json.dumps(self.index))
            bad["documents"][0]["source_sha256"] = "not-a-hash"
            path.write_text(json.dumps(bad), encoding="utf-8")
            self.assertEqual([], load_index(path)["documents"])


if __name__ == "__main__":
    unittest.main()
