# Backup-Check

Ransomware is survivable if the backup works. This checks that it does: it opens the newest archive, restores a sample **in memory** and compares it with the originals. Python 3.10+, no other packages.

```
python3 -m backupcheck ~/Documents /mnt/backups --state backup-state.json
python3 -m unittest discover -s tests
```

It reports: no backup, an old backup, an archive that will not open, missing files, files that differ, text files that look encrypted, a backup that shrank by half, and a backup your own account can overwrite. It also reports a source folder that cannot be found and source files it cannot read, because those were not compared.

## Limits
- It reads `.tar`, `.tar.gz`, `.tar.xz`, `.tar.bz2` and `.zip`, not disk images or cloud backup services.
- It compares a sample, so a few bad files can be missed.
- It cannot tell whether a copy is kept offline.
