# site/

The project website: one plain HTML page (`index.html`, inline CSS, no
JavaScript, no external fonts or trackers) and five screenshots in `img/`.

## Screenshots

`img/*.svg` are real dnstraf screens, not mock-ups. `make-screens.py` replays the
demo capture from `tests/make-demo-pcap.py` (documentation addresses only)
through dnstraf on a pseudo-terminal, once per page. It reads every cell's
character and colours back through curses, and draws them as SVG in the
classic VGA palette. Box lines are drawn as SVG paths, so they join in any font.

Regenerate them after a change to the screens (Linux or macOS; no root, no
network):

```
python3 site/make-screens.py            # writes site/img/{monitor,stats,bytes,latency,abuse}.svg
```

## Preview

```
python3 -m http.server 8765 --directory site
```
