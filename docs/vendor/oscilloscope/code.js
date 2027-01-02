"use client";
import { jsx as _jsx, jsxs as _jsxs } from "react/jsx-runtime";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Button } from "@cloudflare/kumo";
import { CheckIcon, CopyIcon } from "@phosphor-icons/react";
import { File } from "@pierre/diffs/react";
import {
  OSCILLOSCOPE_CODE_CSS,
  OSCILLOSCOPE_CODE_THEME,
  createCodeOptions,
  inferCodeFilename,
} from "./code-options.js";
export { OSCILLOSCOPE_CODE_CSS, OSCILLOSCOPE_CODE_THEME, createCodeOptions };
function detectOscilloscopeMode(element) {
  if (typeof window === "undefined") return "system";
  const scoped = element?.closest("[data-mode]");
  const modeAttr =
    scoped?.getAttribute("data-mode") ?? document.documentElement.getAttribute("data-mode");
  if (modeAttr === "dark") return "dark";
  if (modeAttr === "light") return "light";
  const target = element ?? document.documentElement;
  const scheme = getComputedStyle(target).colorScheme;
  if (scheme === "dark") return "dark";
  if (scheme === "light") return "light";
  if (
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-color-scheme: dark)").matches
  ) {
    return "dark";
  }
  return "light";
}
/**
 * Syntax-highlighted code block powered by `@pierre/diffs`, styled with Oscilloscope's
 * Fira Mono typography, recessed surfaces, light/dark mode sync, and optional copy button.
 */
export function CodeBlock({
  code,
  lang,
  filename,
  showHeader = false,
  showLineNumbers = true,
  showCopyButton = false,
  copyLabel,
  overflow = "scroll",
  theme = OSCILLOSCOPE_CODE_THEME,
  themeType = "auto",
  prerenderedHTML,
  disableWorkerPool,
  options,
  id,
  className,
  style,
}) {
  const hostRef = useRef(null);
  const copyResetTimer = useRef(null);
  const [copied, setCopied] = useState(false);
  const [resolvedAutoMode, setResolvedAutoMode] = useState(() =>
    themeType === "auto" ? detectOscilloscopeMode(null) : themeType,
  );
  useEffect(() => {
    if (themeType !== "auto") return;
    const host = hostRef.current;
    const sync = () => setResolvedAutoMode(detectOscilloscopeMode(host));
    sync();
    const mo = typeof MutationObserver === "function" ? new MutationObserver(() => sync()) : null;
    if (mo) {
      let node = host ?? document.documentElement;
      while (node) {
        mo.observe(node, {
          attributes: true,
          attributeFilter: ["data-mode", "data-theme", "class", "style"],
        });
        node = node.parentElement;
      }
    }
    const mq =
      typeof window.matchMedia === "function" ? window.matchMedia("(prefers-color-scheme: dark)") : null;
    mq?.addEventListener("change", sync);
    return () => {
      mo?.disconnect();
      mq?.removeEventListener("change", sync);
    };
  }, [themeType]);
  useEffect(() => {
    return () => {
      if (copyResetTimer.current !== null) {
        window.clearTimeout(copyResetTimer.current);
      }
    };
  }, []);
  const handleCopy = useCallback(async () => {
    if (typeof navigator === "undefined" || !navigator.clipboard?.writeText) return;
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      if (copyResetTimer.current !== null) {
        window.clearTimeout(copyResetTimer.current);
      }
      copyResetTimer.current = window.setTimeout(() => {
        setCopied(false);
        copyResetTimer.current = null;
      }, 2000);
    } catch {
      // Ignore clipboard permission failures so the UI never throws.
    }
  }, [code]);
  const resolvedName = inferCodeFilename(filename, lang);
  const file = useMemo(
    () => ({
      name: resolvedName,
      contents: code,
      ...(lang ? { lang } : null),
    }),
    [resolvedName, code, lang],
  );
  const effectiveThemeType = themeType === "auto" ? resolvedAutoMode : themeType;
  const pierreOptions = useMemo(
    () =>
      createCodeOptions({
        showLineNumbers,
        overflow,
        theme,
        themeType: effectiveThemeType,
        options,
      }),
    [showLineNumbers, overflow, theme, effectiveThemeType, options],
  );
  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;
    let shadowObserver = null;
    let observedRoot = null;
    const syncScrollableFocus = () => {
      const container = host.querySelector("diffs-container");
      const root = container?.shadowRoot ?? null;
      if (root && root !== observedRoot && typeof MutationObserver === "function") {
        shadowObserver?.disconnect();
        observedRoot = root;
        shadowObserver = new MutationObserver(syncScrollableFocus);
        shadowObserver.observe(root, { childList: true, subtree: true });
      }
      const codeEl = root?.querySelector("[data-code]");
      if (!codeEl) return;
      if (overflow === "scroll") {
        if (codeEl.getAttribute("tabindex") !== "0") codeEl.setAttribute("tabindex", "0");
      } else if (codeEl.hasAttribute("tabindex")) {
        codeEl.removeAttribute("tabindex");
      }
    };
    syncScrollableFocus();
    const hostObserver =
      typeof MutationObserver === "function" ? new MutationObserver(syncScrollableFocus) : null;
    hostObserver?.observe(host, { childList: true, subtree: true });
    return () => {
      hostObserver?.disconnect();
      shadowObserver?.disconnect();
    };
  }, [overflow, code, lang, filename, showLineNumbers, effectiveThemeType]);
  const baseCopyLabel = copyLabel ?? (filename ? `Copy ${filename}` : "Copy code");
  const copiedLabel = filename ? `${filename} copied` : "Code copied";
  const accessibleCopyLabel = copied ? copiedLabel : baseCopyLabel;
  const copyButton = showCopyButton
    ? _jsx(Button, {
        type: "button",
        size: "sm",
        shape: "square",
        variant: "secondary",
        className: showHeader ? "osc-code-copy" : "osc-code-copy osc-code-copy-floating",
        "aria-label": accessibleCopyLabel,
        title: accessibleCopyLabel,
        onClick: handleCopy,
        children: copied
          ? _jsx(CheckIcon, { size: 14, "aria-hidden": true })
          : _jsx(CopyIcon, { size: 14, "aria-hidden": true }),
      })
    : null;
  return _jsxs("div", {
    ref: hostRef,
    id: id,
    className: className ? "osc-code " + className : "osc-code",
    style: style,
    "data-osc-code-theme": effectiveThemeType,
    children: [
      showHeader &&
        _jsxs("div", {
          className: "osc-code-header",
          children: [
            _jsx("span", { className: "osc-code-filename", children: resolvedName }),
            copyButton,
          ],
        }),
      _jsxs("div", {
        className: "osc-code-body",
        children: [
          !showHeader && copyButton,
          _jsx(File, {
            file: file,
            options: pierreOptions,
            prerenderedHTML: prerenderedHTML,
            disableWorkerPool: disableWorkerPool,
          }),
        ],
      }),
    ],
  });
}
