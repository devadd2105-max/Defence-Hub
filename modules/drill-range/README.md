# Drill-Range

Does harmless things that look like an attack, then scores which tools noticed. The drills work in a temporary folder and on 127.0.0.1. One needs an ordinary folder: it makes a short-lived `.drill-tmp` folder beside the modules folder (or in your home folder) and deletes it. `--report` writes the scoreboard file.

```
sudo python3 drill.py --report scoreboard.md
```

The latest run is in [scoreboard.md](scoreboard.md). It needs Linux and the neighbouring modules, so it runs from inside Defence-Hub.

```
python3 -m unittest discover -s tests
```
