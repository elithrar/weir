# Oscilloscope

## Use in a React app

Use the app's package manager. Choose one command and commit the lockfile to pin the result.

```sh
# Latest stable release
npm install @cloudflare/kumo @phosphor-icons/react 'github:elithrar/oscilloscope#semver:*'

# Tip of main
npm install @cloudflare/kumo @phosphor-icons/react github:elithrar/oscilloscope#main
```

Match Kumo to `peerDependencies` in the selected revision's [package.json](package.json).
Use Kumo's peer ranges for `react`, `react-dom` and `@phosphor-icons/react`.
Add `echarts` for ECharts components, or `@pierre/diffs` for `oscilloscope/code` and `oscilloscope/code/ssr`.

- Import components from `@cloudflare/kumo` as in the [React example](README.md#install).
- Load `oscilloscope/styles.css` once at the app entry point. If Kumo's CSS is already
  loaded, import only `oscilloscope/theme.css` after it.
- Set `<html data-theme="oscilloscope">` so menus and dialogs rendered through portals
  inherit the theme. Add `data-mode="dark"` to that element for dark mode.

## Work in this repository

- Run `npm ci` then `npm run dev`. Use `npm run` to list available scripts.
- Follow imports in `demo/Catalogue.tsx` to the component examples. Keep page layout in `demo/`.
- Follow `theme.css` to the tokens and component rules in `theme/`. Scope selectors to
  the theme and prefer `data-kumo-component` and `data-kumo-part` where available.
- Use `Dialog` and `AboutDialog` from `oscilloscope/dialog` for scrollable inspectors with Kumo menus
  and System OS-style About modals. Edit `src/dialog.tsx` and run `npm run build:dialog` to regenerate
  the shipped module and types.
- Use `Waveform` from `oscilloscope/waveform` for live audio and dictation traces.
  Edit `src/waveform.tsx` and run `npm run build:waveform` to regenerate the shipped module and types.
- Use `CodeBlock` from `oscilloscope/code` (or `preloadCodeBlock` / `renderCodeBlockHTML` from
  `oscilloscope/code/ssr` for zero-JS SSR/Astro) for `@pierre/diffs` syntax highlighting.
  Edit `src/code-options.ts`, `src/code.tsx`, or `src/code-ssr.ts` and run `npm run build:code`
  to regenerate the shipped modules and types.
- See `docs/charts.md` for `oscilloscope/charts`. Edit `charts.js` and regenerate its
  declarations with `npm run types:charts` when the public types change.

## Verify changes

- Cover fixes with a regression test in `test/`. Use `npm test` for logic, `npm run test:quick`
  for browser checks and `npm run verify` for the full suite. Install missing browsers with
  `npx playwright install`.
- Inspect the affected example in both modes on desktop and a narrow touch screen.
  Check keyboard focus, tap targets and open menus for clipping and layout shifts.
