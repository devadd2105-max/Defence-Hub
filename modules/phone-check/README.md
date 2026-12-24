# Phone-Check

Plug in an Android phone and see what would let someone spy on it or get into it: old security updates, apps from outside the app stores, apps that can control the screen or read notifications, device administrators, wireless debugging and a missing screen lock. It reads only. Python 3.10+ and `adb`, no other packages.

```
python3 -m phonecheck
python3 -m phonecheck --facts samples/infected.json
```

On the phone, turn on Developer options and USB debugging, run the check, then **turn USB debugging off again**.

This copy lives in Defence-Hub. The tool also has [its own repository](https://github.com/devadd2105-max/Phone-Check).

## Limits
- Android only. iPhones cannot be checked this way.
- It does not scan for malware. An app from a store can still be harmful.
- Tested on an emulator and sample readings, not on a physical phone.
- Makers' own apps may show as not from a store.
