import type {
  FileContents,
  FileOptions,
  SupportedLanguages,
  ThemeTypes,
  ThemesType,
} from "@pierre/diffs";
import { OSCILLOSCOPE_CODE_CSS, OSCILLOSCOPE_CODE_THEME, createCodeOptions } from "./code-options.js";
export { OSCILLOSCOPE_CODE_CSS, OSCILLOSCOPE_CODE_THEME, createCodeOptions };
export interface PreloadCodeBlockOptions {
  /** Source code string to highlight on the server or at build time. */
  code: string;
  /** Language grammar name for @pierre/diffs (or inferred from `filename`). */
  lang?: SupportedLanguages;
  /** Filename shown in the optional header and used to infer language when `lang` is omitted. */
  filename?: string;
  /** Include the Oscilloscope header bar in `html`. Defaults to false. */
  showHeader?: boolean;
  /** Show line numbers in the gutter. Defaults to true. */
  showLineNumbers?: boolean;
  /** Horizontal overflow behavior. Defaults to "scroll". */
  overflow?: "scroll" | "wrap";
  /** Light and dark theme names passed to @pierre/diffs. */
  theme?: ThemesType;
  /** Color mode passed to @pierre/diffs. Defaults to `"system"`, inheriting Oscilloscope's `color-scheme`. */
  themeType?: ThemeTypes;
  /** Additional @pierre/diffs FileOptions merged with Oscilloscope defaults. */
  options?: FileOptions<undefined, undefined>;
  /** Extra CSS classes appended to `.osc-code` in the returned `html` snippet. */
  className?: string;
}
export interface PreloadedCodeBlockResult {
  file: FileContents;
  options: FileOptions<undefined, undefined>;
  /** Declarative Shadow DOM inner HTML suitable for `<template shadowrootmode="open">` or `<CodeBlock prerenderedHTML={...} />`. */
  prerenderedHTML: string;
  /** Complete zero-JS `.osc-code` HTML fragment using Declarative Shadow DOM. */
  html: string;
}
/**
 * Highlight a code block at build time or on the server with `@pierre/diffs/ssr`,
 * styled to match Oscilloscope's tokens and light/dark `color-scheme`.
 */
export declare function preloadCodeBlock({
  code,
  lang,
  filename,
  showHeader,
  showLineNumbers,
  overflow,
  theme,
  themeType,
  options,
  className,
}: PreloadCodeBlockOptions): Promise<PreloadedCodeBlockResult>;
/** Convenience wrapper returning the ready-to-embed zero-JS Declarative Shadow DOM HTML string. */
export declare function renderCodeBlockHTML(options: PreloadCodeBlockOptions): Promise<string>;
