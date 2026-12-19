// Full-size view of a chat image. Escape, the close button or a click outside the image
// closes it; Escape is caught before the chat panel sees it, so only the lightbox closes.
import { useEffect, useRef } from "react";
import { createPortal } from "react-dom";
import { XMarkIcon } from "@heroicons/react/24/outline";
import { AuthImage } from "./AuthImage";

export type LightboxImage = { apiPath: string; alt: string } | { localUrl: string; alt: string };

export function Lightbox({ image, onClose }: { image: LightboxImage; onClose: () => void }) {
  const closeBtn = useRef<HTMLButtonElement>(null);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;

  useEffect(() => {
    const opener = document.activeElement as HTMLElement | null;
    closeBtn.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      e.stopPropagation();
      e.preventDefault();
      closeRef.current();
    };
    // Capture phase on the document: runs before React's handlers on the panel.
    document.addEventListener("keydown", onKey, true);
    return () => {
      document.removeEventListener("keydown", onKey, true);
      opener?.focus?.();
    };
  }, []);

  const cls = "max-h-[85vh] max-w-[90vw] rounded-md bg-surface object-contain shadow-xl";
  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-label={`Image: ${image.alt}`}
      className="fixed inset-0 z-[70] flex flex-col items-center justify-center gap-3 bg-ink/80 p-6"
      onClick={(e) => e.target === e.currentTarget && onClose()}
    >
      <button
        ref={closeBtn}
        type="button"
        onClick={onClose}
        className="absolute right-4 top-4 rounded-md p-1.5 text-white/80 hover:bg-white/10 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white/60"
        aria-label="Close image"
      >
        <XMarkIcon className="h-6 w-6" aria-hidden="true" />
      </button>
      {"apiPath" in image ? (
        <AuthImage apiPath={image.apiPath} alt={image.alt} className={cls} />
      ) : (
        <img src={image.localUrl} alt={image.alt} className={cls} />
      )}
      <p className="max-w-[90vw] truncate text-xs text-white/80">{image.alt}</p>
    </div>,
    document.body,
  );
}
