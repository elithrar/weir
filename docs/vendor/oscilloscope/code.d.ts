import { type CSSProperties } from "react";
import type { FileOptions, SupportedLanguages, ThemeTypes, ThemesType } from "@pierre/diffs";
import { OSCILLOSCOPE_CODE_CSS, OSCILLOSCOPE_CODE_THEME, createCodeOptions } from "./code-options.js";
export { OSCILLOSCOPE_CODE_CSS, OSCILLOSCOPE_CODE_THEME, createCodeOptions };
export type CodeThemeMode = "auto" | ThemeTypes;
export interface CodeBlockProps {
  /** Source code string to highlight. */
  code: string;
  /** Language grammar name for @pierre/diffs (or inferred from `filename`). */
  lang?: SupportedLanguages;
  /** Filename shown in the optional header and used to infer language when `lang` is omitted. */
  filename?: string;
  /** Show the Oscilloscope header bar with the filename. Defaults to false. */
  showHeader?: boolean;
  /** Show line numbers in the gutter. Defaults to true. */
  showLineNumbers?: boolean;
  /** Show a copy-to-clipboard button. Defaults to false. */
  showCopyButton?: boolean;
  /** Accessible label for the copy button. Defaults to "Copy code" or "Copy <filename>". */
  copyLabel?: string;
  /** Horizontal overflow behavior. Defaults to "scroll". */
  overflow?: "scroll" | "wrap";
  /** Light and dark theme names passed to @pierre/diffs. */
  theme?: ThemesType;
  /**
   * Color mode behavior. `"auto"` (default) follows Oscilloscope's `data-mode="dark"`
   * attribute and `prefers-color-scheme`. Pass `"light"`, `"dark"`, or `"system"` to override.
   */
  themeType?: CodeThemeMode;
  /** Optional SSR HTML from `preloadCodeBlock()` in `oscilloscope/code/ssr`. */
  prerenderedHTML?: string;
  /** Forwarded to @pierre/diffs `<File />` to bypass WorkerPoolContext when desired. */
  disableWorkerPool?: boolean;
  /** Additional @pierre/diffs FileOptions merged with Oscilloscope defaults. */
  options?: FileOptions<undefined, undefined>;
  id?: string;
  className?: string;
  style?: CSSProperties;
}
/**
 * Syntax-highlighted code block powered by `@pierre/diffs`, styled with Oscilloscope's
 * Fira Mono typography, recessed surfaces, light/dark mode sync, and optional copy button.
 */
export declare function CodeBlock({
  code,
  lang,
  filename,
  showHeader,
  showLineNumbers,
  showCopyButton,
  copyLabel,
  overflow,
  theme,
  themeType,
  prerenderedHTML,
  disableWorkerPool,
  options,
  id,
  className,
  style,
}: CodeBlockProps): import("react").JSX.Element;
