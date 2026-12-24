# Lock-Check

If your laptop were lost or stolen today, what would the finder get? This reads four settings on Windows, macOS or Linux: disk encryption, automatic sign-in, screen locking and the firewall. It changes nothing. Python 3.10+, no other packages.

```
python3 -m lockcheck --facts
```

Run it as administrator on Windows to read BitLocker. Anything it cannot read is listed as not checked. Each alert's `host` is this computer's name.

This copy lives in Defence-Hub. The tool also has [its own repository](https://github.com/devadd2105-max/Lock-Check).

## Limits
- It cannot stop a theft, find the device or wipe it. Turn on your system's find-my-device feature yourself.
- Screen lock on macOS, and automatic sign-in and firewall on Linux, are not read yet.
- Encryption does not protect a computer that is stolen while unlocked.
