// Markdown of the run chat — chat-agent replies and the analyst's own messages. A reply
// may quote repository text (untrusted), so: no raw HTML (shown as literal text; no
// rehype-raw), only http(s) links, shown as their full URL and opened in a new tab
// with rel="noopener noreferrer nofollow", and an image is shown only when it is an
// attachment of this run — fetched with the token — otherwise its alt text stands in.
import { useEffect, useRef, useState, type ReactNode } from "react";
import ReactMarkdown, { type Components } from "react-markdown";
import remarkGfm from "remark-gfm";
import { CheckIcon, ClipboardDocumentIcon } from "@heroicons/react/24/outline";
import { AuthImage } from "./AuthImage";
import { runAttachmentPath } from "./attachments";
import { preserveLineBreaks, remarkHtmlAsText } from "./markdownText";

/** The URL when it is an absolute http(s) link, else null (inert). */
export function webLink(href: string | undefined): string | null {
  if (!href) return null;
  try {
    const u = new URL(href);
    return u.protocol === "https:" || u.protocol === "http:" ? u.href : null;
  } catch {
    return null;
  }
}

async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

/** Small "copy" icon button that confirms with a check for a moment. */
export function CopyButton({
  getText,
  label,
  className = "",
  showLabel = false,
}: {
  getText: () => string;
  label: string;
  className?: string;
  showLabel?: boolean;
}) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  useEffect(() => {
    if (state === "idle") return;
    const t = setTimeout(() => setState("idle"), 1500);
    return () => clearTimeout(t);
  }, [state]);
  const text = state === "copied" ? "Copied" : state === "failed" ? "Copy failed" : label;
  return (
    <button
      type="button"
      onClick={async () => setState((await copyText(getText())) ? "copied" : "failed")}
      className={`inline-flex items-center gap-1 rounded px-1 py-0.5 text-[11px] text-slate transition hover:bg-canvas hover:text-ink ${className}`}
      aria-label={text}
      title={text}
    >
      {state === "copied" ? <CheckIcon className="h-3.5 w-3.5" aria-hidden="true" /> : <ClipboardDocumentIcon className="h-3.5 w-3.5" aria-hidden="true" />}
      {showLabel && <span aria-hidden="true">{state === "idle" ? "Copy" : text}</span>}
      <span className="sr-only" role="status">{state === "copied" ? "Copied" : ""}</span>
    </button>
  );
}

function CodeBlock({ children }: { children?: ReactNode }) {
  const ref = useRef<HTMLPreElement>(null);
  return (
    <div className="group relative">
      <pre ref={ref}>{children}</pre>
      <CopyButton
        getText={() => ref.current?.textContent ?? ""}
        label="Copy code"
        className="absolute right-1.5 top-1.5 border border-line bg-surface opacity-0 focus-visible:opacity-100 group-hover:opacity-100"
      />
    </div>
  );
}

const PLUGINS = [remarkGfm, remarkHtmlAsText];
const currentOrigin = () => (typeof window === "undefined" ? "" : window.location.origin);

export function ChatMarkdown({
  text,
  runId,
  onOpenImage,
  variant = "reply",
  origin = currentOrigin(),
}: {
  text: string;
  runId: string;
  onOpenImage: (img: { apiPath: string; alt: string }) => void;
  /** "user": the analyst's message inside the bubble — keeps single line breaks. */
  variant?: "reply" | "user";
  /** Page origin (for the attachment-URL check); a parameter so tests can render it. */
  origin?: string;
}) {
  const components: Components = {
    // The link text is the real destination: a reply steered by repository text cannot
    // dress a data-leaking URL up as "the docs". Only http(s) links are clickable.
    a: ({ href, children }) => {
      const url = webLink(href);
      if (!url) return <span>{children}</span>;
      return (
        <a href={url} target="_blank" rel="noopener noreferrer nofollow" title={url}>
          {url}
        </a>
      );
    },
    pre: ({ children }) => <CodeBlock>{children}</CodeBlock>,
    table: ({ children }) => (
      <div className="overflow-x-auto">
        <table>{children}</table>
      </div>
    ),
    img: ({ src, alt }) => {
      const path = runAttachmentPath(typeof src === "string" ? src : null, runId, origin);
      const label = alt?.trim() || "image";
      if (!path) return <span className="text-slate">[{label}]</span>;
      return (
        <button
          type="button"
          className="my-1 block overflow-hidden rounded-lg border border-line"
          onClick={() => onOpenImage({ apiPath: path, alt: label })}
          aria-label={`Open image: ${label}`}
        >
          <AuthImage apiPath={path} alt={label} className="block max-h-64 max-w-full object-contain" />
        </button>
      );
    },
  };
  return (
    <div className={`markdown-chat break-words [overflow-wrap:anywhere] ${variant === "user" ? "markdown-chat-user" : ""}`}>
      <ReactMarkdown remarkPlugins={PLUGINS} components={components}>
        {variant === "user" ? preserveLineBreaks(text) : text}
      </ReactMarkdown>
    </div>
  );
}
