# Data-Sweep

Personal data you do not keep cannot be stolen. This finds Singapore NRIC/FIN numbers and payment card numbers in text files, checks their check digits, and never writes a full value. Python 3.10+, no other packages.

```
python3 -m datasweep samples/
```

## Limits
- Text files under 5 MB only: not inside PDFs, Office files, images, archives or databases.
- Names, addresses, emails and phone numbers are not looked for.
- Some random numbers will pass the check digit.
