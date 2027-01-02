import { preloadFile } from "@pierre/diffs/ssr";
import {
  OSCILLOSCOPE_CODE_CSS,
  OSCILLOSCOPE_CODE_THEME,
  createCodeOptions,
  inferCodeFilename,
} from "./code-options.js";
export { OSCILLOSCOPE_CODE_CSS, OSCILLOSCOPE_CODE_THEME, createCodeOptions };
function escapeHtml(value) {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}
/**
 * Highlight a code block at build time or on the server with `@pierre/diffs/ssr`,
 * styled to match Oscilloscope's tokens and light/dark `color-scheme`.
 */
export async function preloadCodeBlock({
  code,
  lang,
  filename,
  showHeader = false,
  showLineNumbers = true,
  overflow = "scroll",
  theme = OSCILLOSCOPE_CODE_THEME,
  themeType = "system",
  options,
  className,
}) {
  const resolvedName = inferCodeFilename(filename, lang);
  const file = {
    name: resolvedName,
    contents: code,
    ...(lang ? { lang } : null),
  };
  const pierreOptions = createCodeOptions({
    showLineNumbers,
    overflow,
    theme,
    themeType,
    options,
  });
  const { prerenderedHTML: rawPrerenderedHTML } = await preloadFile({
    file,
    options: pierreOptions,
  });
  const prerenderedHTML =
    overflow === "scroll"
      ? rawPrerenderedHTML.replace(
          /<code data-code=""(?![^>]*\btabindex=)/g,
          '<code data-code="" tabindex="0"',
        )
      : rawPrerenderedHTML;
  const rootClass = className ? `osc-code ${escapeHtml(className)}` : "osc-code";
  const headerHtml = showHeader
    ? `<div class="osc-code-header"><span class="osc-code-filename">${escapeHtml(resolvedName)}</span></div>`
    : "";
  const html = `<div class="${rootClass}">${headerHtml}<div class="osc-code-body"><diffs-container><template shadowrootmode="open">${prerenderedHTML}</template></diffs-container></div></div>`;
  return {
    file,
    options: pierreOptions,
    prerenderedHTML,
    html,
  };
}
/** Convenience wrapper returning the ready-to-embed zero-JS Declarative Shadow DOM HTML string. */
export async function renderCodeBlockHTML(options) {
  const { html } = await preloadCodeBlock(options);
  return html;
}
