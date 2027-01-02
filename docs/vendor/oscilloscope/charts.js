// Canvas text and strokes cannot inherit CSS. Build the Kumo display props and
// ECharts options together, without depending on a React or ECharts runtime.
/**
 * @typedef {object} ChartColors
 * @property {string} [backgroundColor] Solid display background. Omit for the blue screen.
 * @property {string} [foregroundColor] Labels and the default trace on a custom display.
 * @property {string} [gridColor] Axis lines and grid. Defaults to a muted foreground.
 * @property {readonly string[]} [traceColors] Series colors in drawing order.
 */

/** @param {ChartColors} [colors] */
export function createChartTheme({ backgroundColor, foregroundColor, gridColor, traceColors } = {}) {
  const ink = foregroundColor ?? "#f3f6ff";
  const text = { color: ink, fontFamily: '"Fira Mono", monospace', fontSize: 12 };
  const rule = {
    color: gridColor ?? foregroundColor ?? "#eff6ff",
    opacity: gridColor ? 1 : 0.36,
    width: 1,
  };
  const axis = {
    axisLabel: { ...text, textBorderWidth: 2, textBorderColor: backgroundColor ?? "#092487" },
    nameTextStyle: text,
    axisTick: { lineStyle: rule },
    axisLine: { lineStyle: rule },
    splitLine: { show: true, lineStyle: rule },
  };
  const chart = {
    color: traceColors?.length
      ? [...traceColors]
      : foregroundColor
        ? [foregroundColor]
        : ["#fffdf0", "#ffdf72", "#81f5ed", "#ffae96", "#e4baff", "#aeffaf"],
    textStyle: text,
    backgroundColor: backgroundColor ?? "transparent",
    animation: false,
    grid: { left: 48, top: 16, right: 28, bottom: 32 },
    tooltip: {
      className: "osc-chart-tooltip",
      confine: true,
      backgroundColor: backgroundColor ?? "#102ca0",
      borderColor: ink,
      borderWidth: 1,
      padding: [5, 9],
      textStyle: text,
      extraCssText: "border-radius:0;box-shadow:2px 2px #051a6f70",
    },
  };
  const display = {
    className: "osc-display",
    style: {
      "--osc-display-bg": backgroundColor,
      "--osc-screen-ink": foregroundColor,
      backgroundImage: backgroundColor ? "none" : undefined,
      color: foregroundColor,
    },
  };
  return { display, chart, axis };
}

const defaults = createChartTheme();
/** @type {ReturnType<typeof createChartTheme>["axis"]} */
export const axis = defaults.axis;
/** @type {ReturnType<typeof createChartTheme>["chart"]} */
export const chart = defaults.chart;
export const traces = chart.color;
export const timeseries = { isDarkMode: true, gradient: false };
export const sankey = { isDarkMode: true, nodeWidth: 10, nodePadding: 16, linkOpacity: 0.32, right: 76 };
export const bubbles = {
  projection: null,
  isDarkMode: false,
  bubbleColor: traces[1],
  bubbleBorderColor: "#102ca0",
  bubbleBorderWidth: 1,
};
export const regions = {
  projection: null,
  isDarkMode: true,
  colorRange: ["#224ebe", "#619cf1", "#83e4eb", "#fff8ba"],
  noDataColor: "#1034ad",
};
export const globe = {
  isDarkMode: true,
  oceanColor: "#143dcd",
  landColor: "#c8deff",
  markerColor: traces[1],
  showGraticule: true,
  autoRotate: false,
};

// Pass the returned module to Kumo's echarts prop. This uses ECharts' public
// theme argument, leaving unrelated charts and global themes untouched.
/** @param {typeof import("echarts/core")} echarts
 *  @param {ChartColors} [colors]
 *  @returns {typeof import("echarts/core")} */
export function withOscilloscope(echarts, colors) {
  const { chart, axis } = colors ? createChartTheme(colors) : defaults;
  const theme = {
    darkMode: true,
    ...(colors && { color: chart.color }),
    backgroundColor: chart.backgroundColor,
    textStyle: chart.textStyle,
    valueAxis: axis,
    categoryAxis: axis,
    timeAxis: axis,
    tooltip: chart.tooltip,
    line: { lineStyle: { width: 1.5 }, symbolSize: 5 },
    sankey: { label: { textBorderWidth: 3, textBorderColor: colors?.backgroundColor ?? "#082477" } },
    animation: false,
  };
  return {
    ...echarts,
    init(element, _defaultTheme, options) {
      return echarts.init(element, theme, options);
    },
  };
}
