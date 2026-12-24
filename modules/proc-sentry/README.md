# Proc-Sentry

Watches programs start and connect on a Linux machine, and reports the suspicious ones as `defence-alert/1` lines. Python 3.10+, no other packages.

```
python3 -m procsentry scan                                  # look once at what is running now
sudo python3 -m procsentry watch --out endpoint.jsonl       # keep watching
python3 -m unittest discover -s tests
```

It reports: programs and scripts run from temporary folders, programs running from memory or deleted files, a server program starting a shell, shells wired to the network, downloads piped into a shell, erasing of history or logs, new listening ports, and connections out from temporary-folder programs.

## How it sees things
It uses the kernel's process-event feed (netlink), which needs root. Without root it polls `/proc` and can miss short programs. `ebpf/procsentry.bt` is an eBPF version of the event feed. **The eBPF script compiles but has never been run**, because the machine it was written on does not allow loading eBPF.

## Limits
- A program that exits within a few milliseconds can be gone before its details are read.
- Code run inside an already trusted program (`python3 -c ...`, injected code) is not seen.
- The rules read command lines, so renaming and splitting commands gets past some of them.
- It reports. It does not stop or kill anything.
- An attacker with root can switch it off.
