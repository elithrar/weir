import { type CSSProperties } from "react";
export interface WaveformProps {
  /** Whether the waveform is actively animating and sampling input. Defaults to true. */
  active?: boolean;
  /** Normalized input level from 0 to 1. Ignored while `analyser` or `getLevel` is supplied. */
  level?: number;
  /** Per-frame level callback returning a number from 0 to 1 without triggering React re-renders. */
  getLevel?: () => number;
  /** Web Audio AnalyserNode sampled directly inside requestAnimationFrame. */
  analyser?: AnalyserNode | null;
  /** Number of horizontal grid intervals (renders `divisions - 1` faint vertical lines). Defaults to 10. */
  divisions?: number;
  /** Sine cycles displayed across the width. Defaults to 5.5. */
  cycles?: number;
  /** Rightward travel speed in cycles per second. Defaults to 1.5. */
  speed?: number;
  /** Trace stroke width in CSS pixels. Defaults to 1.6. */
  strokeWidth?: number;
  /** Override the waveform trace color (CSS color value). Defaults to `--osc-waveform-color`. */
  color?: string;
  /** Override the surface background color (CSS color value). Defaults to `--osc-waveform-bg` (`transparent`). */
  backgroundColor?: string;
  /** Override the faint vertical grid line color. Defaults to `--osc-waveform-grid`. */
  gridColor?: string;
  /** Override the horizontal center baseline color. Defaults to `--osc-waveform-axis`. */
  axisColor?: string;
  /** CSS height or number in pixels. Defaults to `3rem` via CSS unless overridden. */
  height?: CSSProperties["height"];
  /** Accessible description. When omitted, the waveform is hidden from assistive technology. */
  label?: string;
  id?: string;
  className?: string;
  style?: CSSProperties;
}
/** A lightweight, transparent, rightward-flowing sine waveform for live audio and dictation. */
export declare function Waveform({
  active,
  level,
  getLevel,
  analyser,
  divisions,
  cycles,
  speed,
  strokeWidth,
  color,
  backgroundColor,
  gridColor,
  axisColor,
  height,
  label,
  id,
  className,
  style,
}: WaveformProps): import("react").JSX.Element;
