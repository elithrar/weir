# [Oscilloscope](https://oscilloscope.questionable.services/)

Oscilloscope is a Kumo theme for technical, data-first websites.

[![Six channels, three traces and a 1 ms timebase in Oscilloscope](docs/screenshots/instrument.png)](https://oscilloscope.questionable.services/)

- Compact controls, tabular figures and a blue display borrowed from the lab bench.
- Light and dark modes for every [Kumo](https://kumo-ui.com/) component.
- Fira Mono ships with the theme. [Set your own chart colors](docs/charts.md) or try [green on black and white on red](https://oscilloscope.questionable.services/#components/charts/Chart).

<img src="docs/screenshots/radio.png" width="49%" alt="Trigger and coupling controls in light mode" /> <img src="docs/screenshots/slider.png" width="49%" alt="Gain and gate sliders in dark mode" />

## Install

In a React app with a bundler that supports CSS imports, install from the tip of `main`.

```sh
npm install @cloudflare/kumo@2.22.0 @phosphor-icons/react github:elithrar/oscilloscope#main
```

```sh
pnpm add @cloudflare/kumo@2.22.0 @phosphor-icons/react github:elithrar/oscilloscope#main
```

Set `<html data-theme="oscilloscope">` so menus and dialogs inherit the theme too.
Add `data-mode="dark"` to the same element for dark mode.

```tsx
import { useState } from "react";
import { Button, Slider } from "@cloudflare/kumo";
import "oscilloscope/styles.css";

export function Gain() {
  const [gain, setGain] = useState(0);

  return (
    <div style={{ display: "grid", gap: 12 }}>
      <Slider label="Gain / dB" min={-12} max={12} value={gain} onValueChange={setGain} />
      <Button onClick={() => setGain(0)}>Reset</Button>
    </div>
  );
}
```

Already importing Kumo's CSS? Import `oscilloscope/theme.css` after it instead.

Try the [instrument](https://oscilloscope.questionable.services/) or browse the [component catalogue](https://oscilloscope.questionable.services/components/). Press **⌘ K** or **Ctrl K** in the catalogue to jump to an example.

Run `npm ci && npm run dev` from a clone to try it locally.

## Dense displays

- [Inspect a capture](https://oscilloscope.questionable.services/#components/overlays/OscilloscopeDialog) with `Dialog` from `oscilloscope/dialog`. Set `width` for a wide table. The heading stays visible as the body scrolls, and Kumo menus stay inside the modal.
- [Show a System OS-style About dialog](https://oscilloscope.questionable.services/#components/overlays/OscilloscopeAboutDialog) with `AboutDialog` from `oscilloscope/dialog` ([docs](docs/dialog.md)) or the `.osc-about-dialog`, `.osc-about-body`, `.osc-about-logo-plate`, and `.osc-about-lines` classes in static HTML.
- [Show live audio or dictation](https://oscilloscope.questionable.services/#components/inputs/OscilloscopeWaveform) with `Waveform` from `oscilloscope/waveform` ([docs](docs/waveform.md)). Transparent by default, with a rightward-flowing sine trace over faint vertical grid lines and a center axis.
- [Highlight code blocks with `@pierre/diffs`](https://oscilloscope.questionable.services/#components/type/OscilloscopeCodeBlock) using `CodeBlock` from `oscilloscope/code` or zero-JS Declarative Shadow DOM helpers from `oscilloscope/code/ssr` ([docs](docs/code.md)). Matches Oscilloscope's paper surfaces, Fira Mono typography, and light/dark mode automatically.
- `<Table.Header variant="compact">` applies the same vertical padding to header and body cells. Set `--osc-compact-padding` on the table to change it, for example `0px` when the controls set the row height.
- A Kumo `ButtonGroup` inside `.osc-display` uses the display colors. Small keys retain a 34 px touch target around the 24 px face.
- A small `Select` uses less space around the value and caret. Constrain the field to the available width to truncate long values. The menu keeps full labels.
- Fira Mono includes Greek and mathematical symbols such as Δ and ≥ at both weights. The browser loads each subset on demand.

For an SVG plot with fixed trace colors, put `className="osc-plot"` on the SVG inside `.osc-display`. This preserves the display background in forced colors. Leave the class off icons and plots that already adapt to system colors.

## License

[BSD-3-Clause](LICENSE)
