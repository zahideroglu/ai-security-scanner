"""Run with: python3 -m unittest discover -s benchmark"""
import json
import os
import unittest

import score

HERE = os.path.dirname(os.path.abspath(__file__))


class ScoreTest(unittest.TestCase):
    def setUp(self):
        self.truth = json.load(open(os.path.join(HERE, "juice-shop", "ground-truth.json"), encoding="utf-8"))
        self.findings = score.load_findings(os.path.join(HERE, "juice-shop", "sample-findings.sarif"))

    def test_sample_scores(self):
        r = score.score(self.findings, self.truth)
        self.assertEqual(r["findings"], 3)
        self.assertEqual(r["found"], ["multiple-likes", "view-basket"])
        self.assertEqual(r["fabricated_critical"], 1)
        self.assertAlmostEqual(r["precision"], 2 / 3)
        self.assertEqual(r["severity_accuracy"], 1.0)

    def test_ground_truth_is_well_formed(self):
        ids = [e["id"] for e in self.truth["entries"]]
        self.assertEqual(len(ids), len(set(ids)))
        for e in self.truth["entries"]:
            for key in ("path", "keywords", "severity", "skill"):
                self.assertIn(key, e, e["id"])

    def test_same_path_goes_to_the_entry_its_keywords_name(self):
        f = {"rule": "x", "text": "Business logic: rating 0 accepted", "path": "/api/Feedbacks",
             "url": "", "severity": "low"}
        r = score.score([f], self.truth)
        self.assertEqual(r["found"], ["zero-stars"])


if __name__ == "__main__":
    unittest.main()
