import type { FileOptions, SupportedLanguages, ThemeTypes, ThemesType } from "@pierre/diffs";
/**
 * Default light/dark Pierre/Shiki theme pair tuned to maintain >= 4.5:1 WCAG AA
 * contrast against Oscilloscope's warm light paper (#f5f4ed) and dark surface (#161714).
 */
export declare const OSCILLOSCOPE_CODE_THEME: ThemesType;
/**
 * Shadow-DOM CSS injected into @pierre/diffs to match Oscilloscope typography,
 * recessed paper surfaces, WCAG AA line numbers, square geometry, and forced-colors.
 */
export declare const OSCILLOSCOPE_CODE_CSS: string;
export interface OscilloscopeCodeOptionOverrides<LAnnotation = undefined, Caret = undefined> {
  showLineNumbers?: boolean;
  overflow?: "scroll" | "wrap";
  theme?: ThemesType;
  themeType?: ThemeTypes;
  options?: FileOptions<LAnnotation, Caret>;
}
/** Infer a default filename so @pierre/diffs can identify language grammars reliably. */
export declare function inferCodeFilename(
  filename: string | undefined,
  lang: SupportedLanguages | undefined,
): string;
/**
 * Build @pierre/diffs FileOptions configured with Oscilloscope's theme tokens,
 * typography, square framing, and inherited light/dark color-scheme support.
 */
export declare function createCodeOptions<LAnnotation = undefined, Caret = undefined>({
  showLineNumbers,
  overflow,
  theme,
  themeType,
  options,
}?: OscilloscopeCodeOptionOverrides<LAnnotation, Caret>): FileOptions<LAnnotation, Caret>;
