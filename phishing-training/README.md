# Trust Issues

A three-day, single-player mail investigation game for Parr Mail. Players cover Beacon Studio’s inbox, check unfamiliar senders in the fictional Lookout browser and decide which contacts to keep. Each shift has five decisions. The decision log explains the evidence and scoring.

## Build

Use Node 22.2 or later and a current build of the native Parr Mail renderer with selection geometry. From the repository root on a machine set up to build Parr Mail, run

```sh
cargo build --locked -p lizard --bin lizard
node phishing-training/build.mjs
node --test phishing-training/test.mjs
```

Pass a different path to the renderer as the first argument to build.mjs if needed. Serve the contents of `phishing-training/dist/` at any static site root or subdirectory. For a local test, run `python3 -m http.server 3000 --bind 127.0.0.1 --directory phishing-training/dist` and visit http://127.0.0.1:3000/. There is no package install, mail backend, or WebAssembly build.

## How it works

- `cases.mjs` contains the fictional messages, evidence, pages, answers, and daily briefs. It is trusted authored content. Keep all links in the local page table and all domains under .test.
- `build.mjs` runs the native worker for each email at two widths and for each site at one width. It writes 2× PNGs, selection lines, and link rectangles. It checks worker output and rejects unknown destinations and remote resources.
- `web/` implements the training subset of the desktop UI. The browser uses local search and maps destinations to page IDs. Simulated unsafe actions only affect the game. Signature and safety information is scripted. The app never requests credentials, opens real websites or reads the clipboard. The copy button writes a fictional address on explicit request.
- Decisions, contact names, score and sound preference stay in this browser’s local storage. Restart clears campaign progress. Anyone with access to the static files can read the answer key.
- The desktop layout has two expandable windows. At narrower widths use the Mail and Browser switcher. Use J/K or the arrow keys for mail, ? for help and Escape to dismiss dialogs.

After editing scenarios, rebuild and run the tests. Play through Monday with both a saved sender and a one-time decision. Check Tuesday’s inbox routing and Wednesday’s incident log. Verify the selected text matches the displayed page and that opening a simulated unsafe action twice charges only once.

The site includes Parr Mail’s logo and Noto Sans assets, Jersey 10 for the game title, and Lucide icons. License files ship in `dist/assets/`.
