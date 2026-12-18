// Pure markdown helpers of the run chat.

interface MdNode {
  type: string;
  value?: string;
  children?: MdNode[];
}

/**
 * remark plugin: raw HTML in a message or reply is shown as literal text instead of being
 * rendered or silently dropped (there is no rehype-raw; this keeps "<form action=…>"
 * the analyst typed visible as text).
 */
export function remarkHtmlAsText() {
  const walk = (node: MdNode) => {
    if (node.type === "html") node.type = "text";
    node.children?.forEach(walk);
  };
  return (tree: MdNode) => walk(tree);
}

const FENCE = /^ {0,3}(`{3,}|~{3,})/;
const HEADING = /^\s*#{1,6}\s/;
const TABLE_ROW = /^\s*\|/;
const INDENTED = /^(?: {4}|\t)/;
const BLOCK_START = /^\s*(?:[-*+]\s|\d+[.)]\s|#{1,6}\s|>|\||`{3}|~{3})/;

/**
 * The analyst's own message keeps its line breaks (as the plain-text bubble did): every
 * single newline outside a fenced code block becomes a markdown hard break. Blank lines
 * (paragraphs) and code fences are left as they are.
 */
export function preserveLineBreaks(text: string): string {
  const lines = text.replace(/\r\n?/g, "\n").split("\n");
  let fence: string | null = null;
  return lines
    .map((line, i) => {
      const m = line.match(FENCE);
      if (fence) {
        if (m && m[1][0] === fence[0] && m[1].length >= fence.length && !line.slice(m[0].length).trim()) fence = null;
        return line;
      }
      if (m) {
        fence = m[1];
        return line;
      }
      const next = lines[i + 1];
      if (next === undefined || !line.trim() || !next.trim()) return line;
      // Already a hard break, a heading, a table row, indented code, or the next line starts its
      // own block (list item, heading, quote, table, fence): leave as is.
      if (/\\$|  $/.test(line) || HEADING.test(line) || TABLE_ROW.test(line) || INDENTED.test(line) || BLOCK_START.test(next)) return line;
      return `${line}\\`;
    })
    .join("\n");
}
