// Right-panel slot of the app shell. Shell renders an (empty) column to the right of
// <main> and publishes it here; a page portals a panel into it with <RightPanel>. On lg+
// the column is in the flex row, so an open panel pushes the page content (main shrinks);
// below lg the panel itself is a fixed overlay drawer (see RightPanel's classes).
import { createContext, useContext, type ReactNode } from "react";
import { createPortal } from "react-dom";

// undefined: no shell around; null: inside the shell but its column is not mounted yet.
const RightPanelContext = createContext<HTMLElement | null | undefined>(undefined);

export const RightPanelProvider = RightPanelContext.Provider;

/** The shell's right column element (null outside the shell or before it mounted). */
export function useRightPanelTarget(): HTMLElement | null | undefined {
  return useContext(RightPanelContext);
}

/**
 * Render `children` in the shell's right column. Outside a shell (tests, bare pages)
 * it falls back to <body>, where the below-lg overlay classes still apply.
 */
export function RightPanel({ children }: { children: ReactNode }) {
  const target = useRightPanelTarget();
  if (typeof document === "undefined" || target === null) return null;
  return createPortal(children, target ?? document.body);
}
