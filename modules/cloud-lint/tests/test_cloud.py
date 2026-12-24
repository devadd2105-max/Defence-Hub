import json
import os
import sys
import unittest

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


if __name__ == "__main__":
    unittest.main()
