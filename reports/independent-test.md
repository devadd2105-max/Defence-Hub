# Tests on data this project did not write

Repeat with `tools/independent_test.py`; raw figures are in `independent-test.json`.

| Tool and data | Test half |
|---|---|
| Front-Gate, all attack strings (HttpParamsDataset) | 3,757 / 3,921 = 95.8% |
| SQL injection | 97.5% |
| Cross-site scripting | 91.5% |
| Command injection (30 examples) | 80.0% |
| Path traversal | 46.4% (40.2% before three rules added from the training half) |
| Normal strings flagged | 0 / 6,434 (partly from CSIC 2010, used to build Front-Gate) |
| Scam-Check, SMS Spam Collection | 45 / 747 spam flagged "be careful", 63 / 4,827 normal flagged |

Limits: both halves of the attack set come from the same generators, the overall test score was seen before the rules changed,
and no one outside the project has tested the tools. Domain-Sift is left out because it was trained on the public domain list.
