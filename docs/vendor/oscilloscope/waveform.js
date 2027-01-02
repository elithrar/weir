"use client";
import { jsx as _jsx } from "react/jsx-runtime";
import { useEffect, useRef } from "react";
const BUFFER_SIZE = 128;
const ENV_SAMPLE_RATE = 42;
const IDLE_FLOOR = 0.05;
const MAX_DIVISIONS = 200;
const FALLBACK_COLORS = {
  wave: "#143dcd",
  grid: "rgba(20, 61, 205, 0.14)",
  axis: "rgba(20, 61, 205, 0.30)",
};
const CANVAS_STYLE = {
  display: "block",
  inlineSize: "100%",
  blockSize: "100%",
  borderWidth: 0,
  borderStyle: "solid",
  color: "var(--osc-waveform-color, light-dark(#143dcd, #7da4ff))",
  borderInlineColor:
    "var(--osc-waveform-grid, color-mix(in srgb, var(--osc-waveform-color, light-dark(#143dcd, #7da4ff)) 15%, transparent))",
  borderBlockColor:
    "var(--osc-waveform-axis, color-mix(in srgb, var(--osc-waveform-color, light-dark(#143dcd, #7da4ff)) 31%, transparent))",
};
function clamp01(value) {
  if (!Number.isFinite(value)) return 0;
  return value < 0 ? 0 : value > 1 ? 1 : value;
}
function finiteOr(value, fallback) {
  return Number.isFinite(value) ? value : fallback;
}
function sampleAnalyserLevel(analyser, scratch) {
  analyser.getByteTimeDomainData(scratch);
  let sumSq = 0;
  for (let i = 0; i < scratch.length; i++) {
    const centered = ((scratch[i] ?? 128) - 128) / 128;
    sumSq += centered * centered;
  }
  const rms = Math.sqrt(sumSq / Math.max(1, scratch.length));
  // Soft perceptual lift so conversational speech spans the graticule cleanly without clipping.
  return clamp01(Math.pow(Math.min(1, rms * 3.8), 0.72));
}
function readResolvedColors(canvas) {
  const computed = getComputedStyle(canvas);
  return {
    wave: computed.color || FALLBACK_COLORS.wave,
    grid: computed.borderInlineStartColor || FALLBACK_COLORS.grid,
    axis: computed.borderBlockStartColor || FALLBACK_COLORS.axis,
  };
}
/** A lightweight, transparent, rightward-flowing sine waveform for live audio and dictation. */
export function Waveform({
  active = true,
  level,
  getLevel,
  analyser = null,
  divisions = 10,
  cycles = 5.5,
  speed = 1.5,
  strokeWidth = 1.6,
  color,
  backgroundColor,
  gridColor,
  axisColor,
  height,
  label,
  id,
  className,
  style,
}) {
  const hostRef = useRef(null);
  const canvasRef = useRef(null);
  const mountedRef = useRef(false);
  const controlsRef = useRef(null);
  const configRef = useRef({
    active,
    level,
    getLevel,
    analyser,
    divisions,
    cycles,
    speed,
    strokeWidth,
  });
  useEffect(() => {
    const host = hostRef.current;
    const canvas = canvasRef.current;
    if (!host || !canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    const env = new Float32Array(BUFFER_SIZE);
    env.fill(IDLE_FLOOR);
    let head = 0;
    let phase = 0;
    let envAccum = 0;
    let smoothed = IDLE_FLOOR;
    let width = 0;
    let canvasHeight = 0;
    let dpr = Math.min(window.devicePixelRatio || 1, 2);
    let colors = readResolvedColors(canvas);
    let analyserBuf = null;
    let rafId = 0;
    let lastTs = 0;
    let disposed = false;
    const reducedMotionQuery =
      typeof window.matchMedia === "function"
        ? window.matchMedia("(prefers-reduced-motion: reduce)")
        : null;
    const colorSchemeQuery =
      typeof window.matchMedia === "function" ? window.matchMedia("(prefers-color-scheme: dark)") : null;
    const forcedColorsQuery =
      typeof window.matchMedia === "function" ? window.matchMedia("(forced-colors: active)") : null;
    function refreshColors() {
      if (!canvas) return;
      colors = readResolvedColors(canvas);
    }
    // Returns true when backing store dimensions changed (which clears the canvas buffer).
    function syncSize() {
      if (!canvas) return false;
      const rect = canvas.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) {
        width = 0;
        canvasHeight = 0;
        return false;
      }
      width = rect.width;
      canvasHeight = rect.height;
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      const targetW = Math.max(1, Math.round(width * dpr));
      const targetH = Math.max(1, Math.round(canvasHeight * dpr));
      if (canvas.width !== targetW || canvas.height !== targetH) {
        canvas.width = targetW;
        canvas.height = targetH;
        return true;
      }
      return false;
    }
    function atBuf(idx) {
      if (idx < 0) return smoothed;
      const clamped = idx >= BUFFER_SIZE ? BUFFER_SIZE - 1 : idx;
      return env[(head + clamped) % BUFFER_SIZE] ?? IDLE_FLOOR;
    }
    function smoothAt(idx) {
      return (
        atBuf(idx - 2) * 0.1 +
        atBuf(idx - 1) * 0.22 +
        atBuf(idx) * 0.36 +
        atBuf(idx + 1) * 0.22 +
        atBuf(idx + 2) * 0.1
      );
    }
    function sampleEnvelope(u, frac) {
      const pos = u * (BUFFER_SIZE - 6) - frac;
      const i0 = Math.floor(pos);
      const f = pos - i0;
      const s = f * f * (3 - 2 * f);
      const v0 = smoothAt(i0);
      const v1 = smoothAt(i0 + 1);
      return v0 + (v1 - v0) * s;
    }
    function edgeTaper(u) {
      const left = u < 0.05 ? Math.sin((u / 0.05) * (Math.PI * 0.5)) : 1;
      const right = u > 0.94 ? Math.sin(((1 - u) / 0.06) * (Math.PI * 0.5)) : 1;
      return left * right;
    }
    function sampleInput(fallbackWhenActive) {
      const cfg = configRef.current;
      if (!cfg.active) return IDLE_FLOOR;
      if (cfg.analyser) {
        const size = Math.max(32, cfg.analyser.fftSize);
        if (!analyserBuf || analyserBuf.length !== size) {
          analyserBuf = new Uint8Array(new ArrayBuffer(size));
        }
        return Math.max(IDLE_FLOOR, sampleAnalyserLevel(cfg.analyser, analyserBuf));
      }
      if (cfg.getLevel) {
        return Math.max(IDLE_FLOOR, clamp01(cfg.getLevel()));
      }
      if (cfg.level !== undefined) {
        return Math.max(IDLE_FLOOR, clamp01(cfg.level));
      }
      return fallbackWhenActive;
    }
    function drawFrame(staticAmplitude) {
      if (!ctx || width <= 0 || canvasHeight <= 0) return;
      const cfg = configRef.current;
      const divs = Math.min(MAX_DIVISIONS, Math.max(0, Math.round(finiteOr(cfg.divisions, 10))));
      const waveCycles = Math.max(0.5, finiteOr(cfg.cycles, 5.5));
      const lineW = Math.max(0.5, finiteOr(cfg.strokeWidth, 1.6));
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, canvasHeight);
      // 1. Faint vertical grid lines only
      if (divs > 1) {
        ctx.beginPath();
        for (let i = 1; i < divs; i++) {
          const gx = Math.round((i / divs) * width) + 0.5;
          ctx.moveTo(gx, 0);
          ctx.lineTo(gx, canvasHeight);
        }
        ctx.strokeStyle = colors.grid;
        ctx.lineWidth = 1;
        ctx.stroke();
      }
      // 2. Single horizontal center axis
      const midY = Math.round(canvasHeight * 0.5) + 0.5;
      ctx.beginPath();
      ctx.moveTo(0, midY);
      ctx.lineTo(width, midY);
      ctx.strokeStyle = colors.axis;
      ctx.lineWidth = 1;
      ctx.stroke();
      // 3. Rightward-flowing pure sine trace (2*pi*(cycles*u - phase))
      const maxAmp = Math.max(2, canvasHeight * 0.42);
      const steps = Math.max(96, Math.min(240, Math.round(width / 2.5)));
      ctx.beginPath();
      let prevX = 0;
      let prevY = midY;
      for (let i = 0; i <= steps; i++) {
        const u = i / steps;
        const x = u * width;
        const theta = 2 * Math.PI * (waveCycles * u - phase);
        const envelope = staticAmplitude !== undefined ? staticAmplitude : sampleEnvelope(u, envAccum);
        const a = envelope * edgeTaper(u) * maxAmp;
        const y = midY - Math.sin(theta) * a;
        if (i === 0) {
          ctx.moveTo(x, y);
        } else if (i === steps) {
          ctx.lineTo(x, y);
        } else {
          const mx = (prevX + x) * 0.5;
          const my = (prevY + y) * 0.5;
          ctx.quadraticCurveTo(prevX, prevY, mx, my);
        }
        prevX = x;
        prevY = y;
      }
      ctx.strokeStyle = colors.wave;
      ctx.lineWidth = lineW;
      ctx.lineJoin = "round";
      ctx.lineCap = "round";
      ctx.stroke();
    }
    function stopLoop() {
      if (rafId) {
        cancelAnimationFrame(rafId);
        rafId = 0;
      }
      lastTs = 0;
    }
    function shouldAnimate() {
      if (disposed || document.hidden || !configRef.current.active) return false;
      if (width <= 0 || canvasHeight <= 0) return false;
      if (reducedMotionQuery?.matches) return false;
      return true;
    }
    function tick(ts) {
      rafId = 0;
      if (!shouldAnimate()) {
        drawFrame(sampleInput(0.35));
        return;
      }
      const dt = lastTs ? Math.min(0.05, Math.max(0.001, (ts - lastTs) / 1000)) : 1 / 60;
      lastTs = ts;
      const target = sampleInput(IDLE_FLOOR);
      const rate = target > smoothed ? 0.22 : 0.085;
      smoothed += (target - smoothed) * Math.min(1, rate * (dt * 60));
      envAccum += dt * ENV_SAMPLE_RATE;
      while (envAccum >= 1) {
        envAccum -= 1;
        head = (head - 1 + BUFFER_SIZE) % BUFFER_SIZE;
        env[head] = smoothed;
      }
      phase += dt * finiteOr(configRef.current.speed, 1.5);
      if (phase > 1e6 || phase < -1e6) phase %= 1;
      drawFrame();
      rafId = requestAnimationFrame(tick);
    }
    function startOrRedraw() {
      if (disposed) return;
      syncSize();
      refreshColors();
      if (shouldAnimate()) {
        if (!rafId) {
          lastTs = 0;
          rafId = requestAnimationFrame(tick);
        }
      } else {
        stopLoop();
        drawFrame(sampleInput(0.35));
      }
    }
    controlsRef.current = {
      syncVisuals: startOrRedraw,
      redrawIfStatic: () => {
        if (!disposed && !rafId) {
          drawFrame(sampleInput(0.35));
        }
      },
    };
    const ro =
      typeof ResizeObserver === "function"
        ? new ResizeObserver(() => {
            const resized = syncSize();
            if (width <= 0 || canvasHeight <= 0) {
              stopLoop();
              return;
            }
            if (shouldAnimate()) {
              if (resized) drawFrame();
              if (!rafId) {
                lastTs = 0;
                rafId = requestAnimationFrame(tick);
              }
            } else {
              stopLoop();
              drawFrame(sampleInput(0.35));
            }
          })
        : null;
    ro?.observe(host);
    const mo =
      typeof MutationObserver === "function"
        ? new MutationObserver(() => {
            refreshColors();
            if (!rafId) drawFrame(sampleInput(0.35));
          })
        : null;
    if (mo) {
      // Observe host and all ancestors up to <html> so scoped theme/mode toggles refresh canvas colors.
      let node = host;
      while (node) {
        mo.observe(node, {
          attributes: true,
          attributeFilter: ["data-mode", "data-theme", "class", "style"],
        });
        node = node.parentElement;
      }
    }
    const onVisibility = () => startOrRedraw();
    const onMediaChange = () => startOrRedraw();
    document.addEventListener("visibilitychange", onVisibility);
    reducedMotionQuery?.addEventListener("change", onMediaChange);
    colorSchemeQuery?.addEventListener("change", onMediaChange);
    forcedColorsQuery?.addEventListener("change", onMediaChange);
    startOrRedraw();
    return () => {
      disposed = true;
      mountedRef.current = false;
      controlsRef.current = null;
      stopLoop();
      ro?.disconnect();
      mo?.disconnect();
      document.removeEventListener("visibilitychange", onVisibility);
      reducedMotionQuery?.removeEventListener("change", onMediaChange);
      colorSchemeQuery?.removeEventListener("change", onMediaChange);
      forcedColorsQuery?.removeEventListener("change", onMediaChange);
    };
  }, []);
  // Keep configRef fresh on every prop update without forcing layout or style recalculation during live rAF.
  useEffect(() => {
    configRef.current = {
      active,
      level,
      getLevel,
      analyser,
      divisions,
      cycles,
      speed,
      strokeWidth,
    };
    controlsRef.current?.redrawIfStatic();
  }, [active, level, getLevel, analyser, divisions, cycles, speed, strokeWidth]);
  // Re-sync resolved CSS colors, sizing, and rAF lifecycle only on visual/structural prop changes.
  useEffect(() => {
    if (!mountedRef.current) {
      mountedRef.current = true;
      return;
    }
    controlsRef.current?.syncVisuals();
  }, [
    active,
    analyser,
    color,
    backgroundColor,
    gridColor,
    axisColor,
    divisions,
    cycles,
    speed,
    strokeWidth,
    height,
    className,
    style,
  ]);
  const hasInline =
    style !== undefined ||
    height !== undefined ||
    color !== undefined ||
    backgroundColor !== undefined ||
    gridColor !== undefined ||
    axisColor !== undefined;
  const mergedStyle = hasInline
    ? {
        ...style,
        ...(height !== undefined ? { height } : null),
        ...(color !== undefined ? { "--osc-waveform-color": color } : null),
        ...(backgroundColor !== undefined ? { "--osc-waveform-bg": backgroundColor } : null),
        ...(gridColor !== undefined ? { "--osc-waveform-grid": gridColor } : null),
        ...(axisColor !== undefined ? { "--osc-waveform-axis": axisColor } : null),
      }
    : undefined;
  return _jsx("div", {
    ref: hostRef,
    id: id,
    className: className ? "osc-waveform " + className : "osc-waveform",
    style: mergedStyle,
    role: label ? "img" : undefined,
    "aria-label": label,
    "aria-hidden": label ? undefined : true,
    children: _jsx("canvas", { ref: canvasRef, style: CANVAS_STYLE }),
  });
}
