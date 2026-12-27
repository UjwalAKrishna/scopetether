# Demo media

Regenerates `website/demo-data.json`, `assets/demo.mp4`, `assets/demo.gif` and `assets/og-preview.png`.

Needs Node 22 or later, and `curl`, `ffmpeg` and `ffprobe` on PATH. One-time setup:

```sh
npm ci && npm run build
cd scripts/demo && npm install && npx playwright install chromium
```

To reuse an existing Playwright install, skip the second line and set `PLAYWRIGHT_DIR` to the folder that
contains its `node_modules`.

Then, from `scripts/demo/`:

```sh
node capture.mjs
node record.mjs --data ../../website/demo-data.json --out ../../assets
node og.mjs --data ../../website/demo-data.json --out ../../assets/og-preview.png
```

- `capture.mjs` starts `examples/target.mjs` on port 18110 and runs the built CLI and curl against it. It fails if an exit
  code is not the expected one. Scenes, captions and timing are set there.
- `record.mjs` records in real time, so it takes about a minute. It fails if the video is not 30-60 s or a file is
  too large. Add `--estimate` to print the planned length only.
- `terminal-player.js` and `terminal-player.css` are also used by the website. Keep the copies in `website/` identical.

`assets/logo.svg` is written by hand.
