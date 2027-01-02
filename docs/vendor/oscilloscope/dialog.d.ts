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
