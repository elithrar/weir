import { type CSSProperties, type ReactElement, type ReactNode, type Ref } from "react";
export interface DialogProps {
  open: boolean;
  /** Set open to false when the user dismisses the dialog. */
  onClose: () => void;
  /** Visible, non-interactive heading and accessible name. */
  title: string | ReactElement;
  /** Optional controls beside the title, outside the accessible name. */
  titleActions?: ReactNode;
  children: ReactNode;
  /** CSS width or a number in pixels. The viewport still limits the panel. */
  width?: CSSProperties["width"];
  /** The scrollable content region, for example to reset scroll on a tab change. */
  bodyRef?: Ref<HTMLDivElement>;
  closeLabel?: string;
  id?: string;
  className?: string;
}
/** A controlled modal for inspecting data with a fixed title and a scrolling body. */
export declare function Dialog({ open, ...props }: DialogProps): import("react").JSX.Element | null;
export interface AboutDialogProps extends Omit<DialogProps, "children"> {
  /** Wordmark, SVG, or image rendered inside the framed logo plate. */
  logo?: ReactNode;
  /** Optional version or build label shown above the info lines. */
  version?: ReactNode;
  /** License notice or link (for example `<a href="...">BSD-3-Clause license</a>`). */
  license?: ReactNode;
  /** Short description of the application or tool. */
  description?: ReactNode;
  /** Author or maintainer attribution line. */
  credit?: ReactNode;
  /** Additional centered lines or controls rendered below the structured fields. */
  children?: ReactNode;
  /** Background color for `.osc-about-logo-plate` (defaults to `#000000`). */
  plateBackground?: CSSProperties["backgroundColor"];
  /** Wrap `logo` in the framed `.osc-about-logo-plate`. Defaults to `true`. */
  showPlate?: boolean;
}
/** A System OS-style About modal with a framed logo plate and centered details. */
export declare function AboutDialog({
  logo,
  version,
  license,
  description,
  credit,
  children,
  plateBackground,
  showPlate,
  className,
  ...dialogProps
}: AboutDialogProps): import("react").JSX.Element;
