// Images behind the API's bearer auth. `<img src>` cannot send the Authorization header,
// so the bytes are fetched with the token and shown through a blob: URL, which this
// module revokes when the image unmounts. Blobs are cached briefly by path so the same
// attachment shown as a thumbnail and in the lightbox is downloaded once.
import { useEffect, useState, type ImgHTMLAttributes } from "react";
import { getToken } from "../../api/client";

const CACHE_MAX = 40;
const cache = new Map<string, Promise<Blob>>();

function loadBlob(apiPath: string): Promise<Blob> {
  const hit = cache.get(apiPath);
  if (hit) return hit;
  const token = getToken();
  const p = fetch(`/api${apiPath}`, { headers: token ? { Authorization: `Bearer ${token}` } : {} }).then(async (r) => {
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const blob = await r.blob();
    // Only raster images are rendered (the server already refuses anything else).
    if (!/^image\/(png|jpeg|webp|gif)$/i.test(blob.type)) throw new Error("not an image");
    return blob;
  });
  cache.set(apiPath, p);
  p.catch(() => cache.delete(apiPath));
  if (cache.size > CACHE_MAX) cache.delete(cache.keys().next().value as string);
  return p;
}

export type AuthImageState = { url: string | null; failed: boolean };

/** A blob: URL for the API path (e.g. "/runs/{id}/attachments/{aid}"), revoked on unmount/change. */
export function useAuthImage(apiPath: string | null): AuthImageState {
  const [state, setState] = useState<AuthImageState>({ url: null, failed: false });
  useEffect(() => {
    if (!apiPath) {
      setState({ url: null, failed: false });
      return;
    }
    let url: string | null = null;
    let live = true;
    setState({ url: null, failed: false });
    loadBlob(apiPath).then(
      (blob) => {
        if (!live) return;
        url = URL.createObjectURL(blob);
        setState({ url, failed: false });
      },
      () => live && setState({ url: null, failed: true }),
    );
    return () => {
      live = false;
      if (url) URL.revokeObjectURL(url);
    };
  }, [apiPath]);
  return state;
}

/**
 * An authenticated image. While loading it shows a quiet placeholder of the same box;
 * if it cannot be loaded it shows the alt text instead.
 */
export function AuthImage({
  apiPath,
  alt,
  className = "",
  ...rest
}: { apiPath: string; alt: string } & Omit<ImgHTMLAttributes<HTMLImageElement>, "src" | "alt">) {
  const { url, failed } = useAuthImage(apiPath);
  if (failed) return <span className="text-xs italic text-slate">{alt || "Image unavailable"}</span>;
  if (!url) return <span className={`inline-block min-h-[3rem] min-w-[3rem] animate-pulse rounded bg-line/60 ${className}`} role="img" aria-label={alt || "Loading image"} />;
  return <img src={url} alt={alt} className={className} {...rest} />;
}
