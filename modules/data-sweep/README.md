# Data-Sweep

Personal data you do not keep cannot be stolen. This finds Singapore NRIC/FIN numbers and payment card numbers in text files, checks their check digits, and never writes a full value. Python 3.10+, no other packages.

```
python3 -m datasweep samples/
```

## Limits
- Text files under 5 MB only: not inside PDFs, Office files, images, archives or databases.
- Names, addresses, emails and phone numbers are not looked for.
- Some random numbers will pass the check digit, and large tables of numbers can raise false card alerts.
- A card number sitting among other digits is found only if it is one block of 15 or 16 digits or written in the usual groups (such as 4-4-4-4 or 4-6-5).

Exit code: 1 if anything was found, 2 if a path does not exist, otherwise 0.
