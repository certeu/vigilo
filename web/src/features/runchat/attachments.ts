// Pure rules for run chat images: what the composer accepts before uploading (the server
// re-checks from the bytes) and which image URLs a reply may display.

/** Types the API accepts (it sniffs magic bytes; this is only the early, friendly check). */
export const IMAGE_TYPES: readonly string[] = ["image/png", "image/jpeg", "image/webp", "image/gif"];
/** Same limit as the API's MAX_ATTACHMENT_BYTES. */
export const MAX_IMAGE_BYTES = 3_750_000;
/** Images per message. */
export const MAX_IMAGES = 4;
/** `accept` attribute of the file picker. */
export const IMAGE_ACCEPT = IMAGE_TYPES.join(",");

export interface FileLike {
  name: string;
  type: string;
  size: number;
}

export interface ImageCheck<F extends FileLike> {
  accepted: F[];
  /** One sentence per rejected file (or the count limit), in input order. */
  errors: string[];
}

const label = (f: FileLike) => (f.name ? `“${f.name}”` : "This file");

/**
 * Split `incoming` into files to attach and messages for the rest, given `already`
 * images in the draft: wrong type, over 3.75 MB, or past the 4-image limit.
 */
export function checkImages<F extends FileLike>(already: number, incoming: readonly F[]): ImageCheck<F> {
  const accepted: F[] = [];
  const errors: string[] = [];
  let overflow = 0;
  for (const f of incoming) {
    if (!IMAGE_TYPES.includes(f.type.toLowerCase())) {
      errors.push(`${label(f)} can't be attached — only PNG, JPEG, WebP or GIF images.`);
    } else if (f.size > MAX_IMAGE_BYTES) {
      errors.push(`${label(f)} is larger than 3.75 MB.`);
    } else if (f.size === 0) {
      errors.push(`${label(f)} is empty.`);
    } else if (already + accepted.length >= MAX_IMAGES) {
      overflow += 1;
    } else {
      accepted.push(f);
    }
  }
  if (overflow) errors.push(`Up to ${MAX_IMAGES} images per message — ${overflow} not added.`);
  return { accepted, errors };
}

/** Whether the composer has something to send (an image-only message is allowed). */
export function canSubmit(text: string, images: number, maxChars: number): boolean {
  const t = text.trim();
  if (t.length > maxChars) return false;
  return t.length > 0 || images > 0;
}

const ATTACHMENT_PATH = /^(?:\/api)?\/runs\/([^/]+)\/attachments\/([A-Za-z0-9-]+)$/;

/**
 * The API path ("/runs/{runId}/attachments/{id}", without /api) of an image URL found in
 * a reply, or null when the URL is not an attachment of *this* run on this origin. Only
 * such images are displayed (fetched with the token); anything else shows its alt text,
 * so a reply quoting repository content can never make the browser load a remote URL.
 */
export function runAttachmentPath(src: string | null | undefined, runId: string, origin: string): string | null {
  if (!src || !runId) return null;
  let u: URL;
  try {
    u = new URL(src, origin);
  } catch {
    return null;
  }
  if (u.origin !== origin || u.search || u.hash || u.username || u.password) return null;
  const m = u.pathname.match(ATTACHMENT_PATH);
  if (!m) return null;
  let rid: string;
  try {
    rid = decodeURIComponent(m[1]);
  } catch {
    return null;
  }
  if (rid !== runId) return null;
  return `/runs/${encodeURIComponent(runId)}/attachments/${m[2]}`;
}

/** "1.2 MB" / "640 KB" for thumbnails. */
export function formatBytes(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)} MB`;
  return `${Math.max(1, Math.round(n / 1000))} KB`;
}
