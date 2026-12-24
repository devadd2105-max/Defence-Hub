# Cloud-Lint

Finds risky cloud settings in files exported with the AWS command line. It never connects to the account and needs no keys. Python 3.10+, no other packages.

```
python3 -m cloudlint samples/*
python3 -m unittest discover -s tests
```

It reads bucket policies, public access blocks, security groups, IAM policy documents (including `get-policy-version` replies) and the credential report (decoded CSV or the raw `get-credential-report` reply), and reports public storage, management ports open to the internet, allow-everything policies, users and root accounts without MFA, and root access keys. A layout it does not recognise is reported as not checked.

## Limits
- AWS only. It has not been tried on a real account's export, only on the small practice files here.
- It sees one export at a time, so it does not work out what a combination of policies allows.
