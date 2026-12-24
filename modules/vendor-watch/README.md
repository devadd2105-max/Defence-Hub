# Vendor-Watch

Breaches often come through a supplier or an account nobody closed. This checks two registers you keep as CSV files. Python 3.10+, no other packages.

```
python3 -m vendorwatch --vendors samples/vendors.csv --accounts samples/accounts.csv
```

## Limits
- It is only as true as the registers. It cannot look inside a supplier's systems.
- It cannot stop a supplier being breached. It helps you give them less and notice leftovers.
