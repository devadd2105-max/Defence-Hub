import json
import os
import tempfile
import unittest

from defencehub import assetlist, correlate, graph, hard_cases


class AssetList(unittest.TestCase):
    def build(self, lines):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "log"), "w") as fh:
                fh.write("\n".join(lines) + "\n")
            return assetlist.build([d])

    def test_dhcp_solves_the_case_that_needed_a_typed_list(self):
        rows, dropped = self.build(["Nov 20 00:01:02 gw dhcpd[9]: DHCPACK on 10.10.0.17 to aa:bb:cc:dd:ee:ff (LT-07) via eth0"])
        self.assertEqual((rows, dropped), ([("lt-07", ["10.10.0.17"], [])], []))
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.csv")
            with open(path, "w") as fh:
                assetlist.write(rows, fh)
            alerts = [dict(a, _id=f"a{n}") for n, a in enumerate(hard_cases.LAPTOP)]
            self.assertEqual(len(graph.run(alerts, assets=correlate.Assets(path))["incidents"]), 1)

    def test_an_address_two_machines_claim_is_left_out(self):
        rows, dropped = self.build(["11,11/20/26,00:00:01,Renew,10.0.0.5,pc1.corp,AABB", "10,11/21/26,00:00:01,Assign,10.0.0.5,pc2,CCDD"])
        self.assertEqual(rows, [])
        self.assertIn("claimed by pc1, pc2", dropped[0])

    def test_windows_events(self):
        net = {"EventID": 3, "Channel": "Microsoft-Windows-Sysmon/Operational", "Hostname": "UTICA.lab.local", "Initiated": "true"}
        sign = {"EventID": 4624, "Hostname": "UTICA.lab.local", "LogonType": 2, "TargetUserName": "kai"}
        rows, _ = self.build([json.dumps(dict(net, SourceIp="10.0.1.5")), json.dumps(dict(net, SourceIp="0:0:0:0:0:0:0:1")), json.dumps(sign),
                              json.dumps(dict(sign, TargetUserName="UTICA$"))])
        self.assertEqual(rows, [("utica", ["10.0.1.5"], ["kai"])])


if __name__ == "__main__":
    unittest.main()
