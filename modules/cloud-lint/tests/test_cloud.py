import base64
import json
import os
import sys
import unittest
from urllib.parse import quote

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from cloudlint.lint import lint  # noqa: E402


def sample(n):
    with open(os.path.join(ROOT, "samples", n)) as fh:
        return lint(n, fh.read())


class Cloud(unittest.TestCase):
    def test_samples_are_caught(self):
        self.assertEqual(len(sample("bucket-policy.json")), 1)
        self.assertEqual(len(sample("security-groups.json")), 1)
        self.assertEqual(len(sample("credentials.csv")), 2)

    def test_safe_settings_pass(self):
        ok = {"SecurityGroups": [{"IpPermissions": [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]}
        self.assertEqual(lint("a.json", json.dumps(ok)), [])
        narrow = {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:x"}]}
        self.assertEqual(lint("b.json", json.dumps(narrow)), [])


class Regressions(unittest.TestCase):
    HEAD = "user,password_enabled,mfa_active,access_key_1_active,access_key_2_active\n"

    def titles(self, name, text):
        return [a["title"] for a in lint(name, text)]

    def test_get_policy_version_reply(self):
        doc = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
        for document in (doc, quote(json.dumps(doc))):
            reply = {"PolicyVersion": {"Document": document, "VersionId": "v1"}}
            self.assertEqual(self.titles("p.json", json.dumps(reply)), ["A policy allows every action on everything"])

    def test_raw_credential_report_reply(self):
        report = base64.b64encode((self.HEAD + "kai,true,false,false,false\n").encode()).decode()
        reply = {"Content": report, "ReportFormat": "text/csv", "GeneratedTime": "2026-12-24T00:00:00+00:00"}
        self.assertEqual(self.titles("c.json", json.dumps(reply)), ["kai signs in with a password and no MFA"])

    def test_root_without_mfa(self):
        row = "<root_account>,not_supported,false,false,false\n"
        self.assertEqual(self.titles("c.csv", self.HEAD + row), ["The root account has no MFA"])

    def test_policy_version_without_a_document(self):
        self.assertIn("not checked", " ".join(self.titles("p.json", '{"PolicyVersion": {}}')))

    def test_unknown_layouts_are_not_silent(self):
        for name, text in (("a.json", '{"Users": []}'), ("b.csv", "name,value\nx,1\n"), ("c.csv", "")):
            self.assertIn("not checked", " ".join(self.titles(name, text)), name)


if __name__ == "__main__":
    unittest.main()
