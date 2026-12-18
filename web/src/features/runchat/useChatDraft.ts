// The run chat composer's draft: text plus up to 4 images. Sending uploads each image
// (POST /runs/{id}/attachments) and then posts the message with their ids. A failure
// keeps the draft; images that did upload keep their ids so a retry does not upload
// them again (an unused upload stays unbound on the server until a message uses it).
import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError } from "../../api/client";
import { chatErrorMessage, runChatApi, uploadErrorMessage } from "./api";
import { canSubmit, checkImages } from "./attachments";
import { MESSAGE_MAX } from "./chatModel";
import type { RunAttachment, RunMessage } from "./types";

export interface DraftImage {
  key: string;
  file: File;
  /** blob: URL of the local file for the thumbnail (revoked when the image leaves the draft). */
  previewUrl: string;
  uploaded: RunAttachment | null;
}

export type DraftPhase = "uploading" | "sending" | null;

export interface ChatDraft {
  text: string;
  setText: (t: string) => void;
  images: DraftImage[];
  /** Client-side rejections of the last add (type, size, count). */
  notices: string[];
  dismissNotices: () => void;
  /** Server error of the last send. */
  error: string | null;
  phase: DraftPhase;
  canSend: boolean;
  addFiles: (files: readonly File[]) => void;
  removeImage: (key: string) => void;
  submit: () => Promise<boolean>;
}

let seq = 0;

export function useChatDraft(
  runId: string,
  send: (text: string, attachmentIds: readonly string[]) => Promise<RunMessage>,
): ChatDraft {
  const [text, setText] = useState("");
  const [images, setImages] = useState<DraftImage[]>([]);
  const [notices, setNotices] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [phase, setPhase] = useState<DraftPhase>(null);
  const imagesRef = useRef(images);
  imagesRef.current = images;

  // Free the thumbnails' blob URLs when the composer goes away.
  useEffect(() => () => imagesRef.current.forEach((i) => URL.revokeObjectURL(i.previewUrl)), []);

  const addFiles = useCallback((files: readonly File[]) => {
    if (!files.length) return;
    const { accepted, errors } = checkImages(imagesRef.current.length, files);
    setNotices(errors);
    if (!accepted.length) return;
    setError(null);
    const add = accepted.map((file) => ({ key: `img-${++seq}`, file, previewUrl: URL.createObjectURL(file), uploaded: null }));
    setImages((l) => [...l, ...add]);
  }, []);

  const removeImage = useCallback((key: string) => {
    setImages((l) => {
      const gone = l.find((i) => i.key === key);
      if (gone) URL.revokeObjectURL(gone.previewUrl);
      return l.filter((i) => i.key !== key);
    });
    setNotices([]);
  }, []);

  const canSend = phase === null && canSubmit(text, images.length, MESSAGE_MAX);

  const submit = useCallback(async (): Promise<boolean> => {
    if (!canSend) return false;
    setError(null);
    setNotices([]);
    const draft = imagesRef.current;
    const ids: string[] = [];
    try {
      if (draft.some((i) => !i.uploaded)) setPhase("uploading");
      for (const img of draft) {
        let att = img.uploaded;
        if (!att) {
          try {
            att = await runChatApi.upload(runId, img.file);
          } catch (err) {
            setError(uploadErrorMessage(err, img.file.name));
            return false;
          }
          const done = att;
          setImages((l) => l.map((i) => (i.key === img.key ? { ...i, uploaded: done } : i)));
        }
        ids.push(att.id);
      }
      setPhase("sending");
      try {
        await send(text.trim(), ids);
      } catch (err) {
        // An attachment the server no longer accepts (expired, used): upload again next time.
        if (err instanceof ApiError && err.status === 422 && ids.length)
          setImages((l) => l.map((i) => ({ ...i, uploaded: null })));
        setError(chatErrorMessage(err));
        return false;
      }
      draft.forEach((i) => URL.revokeObjectURL(i.previewUrl));
      setImages([]);
      setText("");
      return true;
    } finally {
      setPhase(null);
    }
  }, [canSend, runId, send, text]);

  return {
    text, setText, images, notices, dismissNotices: () => setNotices([]), error, phase, canSend, addFiles, removeImage, submit,
  };
}
