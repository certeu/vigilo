import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import { ChevronDownIcon } from "@heroicons/react/24/outline";

// "Download report" with a choice: HTML (the shareable report, same content as the
// page), the package for code owners (report + patches + proof scripts + raw reports),
// or Markdown (the full text written by the pipeline). A menu button: opening it moves
// focus to the first option, arrow keys move between options, Escape closes it and
// returns focus to the button.
type Kind = "html" | "package" | "markdown";

export function ReportDownload({ html, pkg, markdown, onDownload }: {
  html: boolean;
  pkg: boolean;
  markdown: boolean;
  onDownload: (kind: Kind) => void;
}) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const items = useRef<Array<HTMLButtonElement | null>>([]);
  const options: { kind: Kind; label: string; hint: string; show: boolean }[] = [
    { kind: "html", label: "HTML (.html)", hint: "The report as shown here, in one file to share", show: html },
    { kind: "package", label: "Package for code owners (.zip)", hint: "The report with the patches, proof scripts and raw reports", show: pkg },
    { kind: "markdown", label: "Markdown (.md)", hint: "The full text written by Vigilo", show: markdown },
  ].filter((o) => o.show) as { kind: Kind; label: string; hint: string; show: boolean }[];

  const close = (focusButton: boolean) => {
    setOpen(false);
    if (focusButton) button.current?.focus();
  };

  useEffect(() => {
    if (!open) return;
    items.current[0]?.focus();
    const outside = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); };
    document.addEventListener("mousedown", outside);
    return () => document.removeEventListener("mousedown", outside);
  }, [open]);

  const onMenuKey = (e: KeyboardEvent<HTMLDivElement>) => {
    const current = items.current.indexOf(document.activeElement as HTMLButtonElement);
    const last = options.length - 1;
    const move = (i: number) => { e.preventDefault(); items.current[i]?.focus(); };
    if (e.key === "Escape") { e.preventDefault(); close(true); }
    else if (e.key === "ArrowDown") move(current >= last ? 0 : current + 1);
    else if (e.key === "ArrowUp") move(current <= 0 ? last : current - 1);
    else if (e.key === "Home") move(0);
    else if (e.key === "End") move(last);
    else if (e.key === "Tab") setOpen(false);
  };

  const pick = (kind: Kind) => { close(true); onDownload(kind); };

  return (
    <div ref={ref} className="relative">
      <button ref={button} type="button" className="btn-primary py-1" aria-haspopup="menu" aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
        onKeyDown={(e) => { if (e.key === "ArrowDown" && !open) { e.preventDefault(); setOpen(true); } }}>
        Download report <ChevronDownIcon className="h-4 w-4" aria-hidden="true" />
      </button>
      {open && (
        <div role="menu" aria-label="Download report" onKeyDown={onMenuKey}
          className="absolute right-0 z-20 mt-1 w-72 overflow-hidden rounded-md border border-line bg-surface shadow-card">
          {options.map((o, i) => (
            <button key={o.kind} ref={(el) => (items.current[i] = el)} type="button" role="menuitem" tabIndex={-1}
              className="block w-full px-3 py-2 text-left hover:bg-canvas focus:bg-canvas focus:outline-none"
              onClick={() => pick(o.kind)}>
              <div className="text-sm font-medium">{o.label}</div>
              <div className="text-xs text-slate">{o.hint}</div>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
