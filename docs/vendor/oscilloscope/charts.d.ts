/**
 * @typedef {object} ChartColors
 * @property {string} [backgroundColor] Solid display background. Omit for the blue screen.
 * @property {string} [foregroundColor] Labels and the default trace on a custom display.
 * @property {string} [gridColor] Axis lines and grid. Defaults to a muted foreground.
 * @property {readonly string[]} [traceColors] Series colors in drawing order.
 */
/** @param {ChartColors} [colors] */
export function createChartTheme({
  backgroundColor,
  foregroundColor,
  gridColor,
  traceColors,
}?: ChartColors): {
  display: {
    className: string;
    style: {
      "--osc-display-bg": string | undefined;
      "--osc-screen-ink": string | undefined;
      backgroundImage: string | undefined;
      color: string | undefined;
    };
  };
  chart: {
    color: string[];
    textStyle: {
      color: string;
      fontFamily: string;
      fontSize: number;
    };
    backgroundColor: string;
    animation: boolean;
    grid: {
      left: number;
      top: number;
      right: number;
      bottom: number;
    };
    tooltip: {
      className: string;
      confine: boolean;
      backgroundColor: string;
      borderColor: string;
      borderWidth: number;
      padding: number[];
      textStyle: {
        color: string;
        fontFamily: string;
        fontSize: number;
      };
      extraCssText: string;
    };
  };
  axis: {
    axisLabel: {
      textBorderWidth: number;
      textBorderColor: string;
      color: string;
      fontFamily: string;
      fontSize: number;
    };
    nameTextStyle: {
      color: string;
      fontFamily: string;
      fontSize: number;
    };
    axisTick: {
      lineStyle: {
        color: string;
        opacity: number;
        width: number;
      };
    };
    axisLine: {
      lineStyle: {
        color: string;
        opacity: number;
        width: number;
      };
    };
    splitLine: {
      show: boolean;
      lineStyle: {
        color: string;
        opacity: number;
        width: number;
      };
    };
  };
};
/** @param {typeof import("echarts/core")} echarts
 *  @param {ChartColors} [colors]
 *  @returns {typeof import("echarts/core")} */
export function withOscilloscope(
  echarts: typeof import("echarts/core"),
  colors?: ChartColors,
): typeof import("echarts/core");
/** @type {ReturnType<typeof createChartTheme>["axis"]} */
export const axis: ReturnType<typeof createChartTheme>["axis"];
/** @type {ReturnType<typeof createChartTheme>["chart"]} */
export const chart: ReturnType<typeof createChartTheme>["chart"];
export const traces: string[];
export namespace timeseries {
  let isDarkMode: boolean;
  let gradient: boolean;
}
export namespace sankey {
  let isDarkMode_1: boolean;
  export { isDarkMode_1 as isDarkMode };
  export let nodeWidth: number;
  export let nodePadding: number;
  export let linkOpacity: number;
  export let right: number;
}
export namespace bubbles {
  export let projection: null;
  let isDarkMode_2: boolean;
  export { isDarkMode_2 as isDarkMode };
  export let bubbleColor: string;
  export let bubbleBorderColor: string;
  export let bubbleBorderWidth: number;
}
export namespace regions {
  let projection_1: null;
  export { projection_1 as projection };
  let isDarkMode_3: boolean;
  export { isDarkMode_3 as isDarkMode };
  export let colorRange: string[];
  export let noDataColor: string;
}
export namespace globe {
  let isDarkMode_4: boolean;
  export { isDarkMode_4 as isDarkMode };
  export let oceanColor: string;
  export let landColor: string;
  export let markerColor: string;
  export let showGraticule: boolean;
  export let autoRotate: boolean;
}
export type ChartColors = {
  /**
   * Solid display background. Omit for the blue screen.
   */
  backgroundColor?: string | undefined;
  /**
   * Labels and the default trace on a custom display.
   */
  foregroundColor?: string | undefined;
  /**
   * Axis lines and grid. Defaults to a muted foreground.
   */
  gridColor?: string | undefined;
  /**
   * Series colors in drawing order.
   */
  traceColors?: readonly string[] | undefined;
};
