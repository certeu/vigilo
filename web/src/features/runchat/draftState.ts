// What stays in the composer after a send: the analyst can paste an image or keep
// typing while a slow upload runs; only what was actually sent leaves the draft.

export interface AfterSend<T> {
  images: T[];
  text: string;
  /** Images that left the draft (their preview URLs can be revoked). */
  revoke: T[];
}

/** Images are matched by key: an upload replaces the draft entry with a new object. */
export function afterSend<T extends { key: string }>(
  current: readonly T[],
  sent: readonly T[],
  currentText: string,
  sentText: string,
): AfterSend<T> {
  const gone = new Set(sent.map((i) => i.key));
  return {
    images: current.filter((i) => !gone.has(i.key)),
    text: currentText.trim() === sentText.trim() ? "" : currentText,
    revoke: current.filter((i) => gone.has(i.key)),
  };
}
