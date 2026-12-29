// Incremental NDJSON / stream-json line splitter that keeps a trailing partial line.
export function createLineParser({ maxLineBytes = 1024 * 1024 } = {}) {
  let buf = "";
  const lines = [];
  return {
    push(chunk) {
      buf += Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk);
      if (buf.length > maxLineBytes * 4) buf = buf.slice(-maxLineBytes * 2);
      let idx;
      while ((idx = buf.indexOf("\n")) !== -1) {
        let line = buf.slice(0, idx);
        buf = buf.slice(idx + 1);
        if (line.endsWith("\r")) line = line.slice(0, -1);
        if (line.length > maxLineBytes) line = line.slice(0, maxLineBytes);
        if (line) lines.push(line);
      }
    },
    finish() {
      if (buf) {
        let line = buf;
        if (line.endsWith("\r")) line = line.slice(0, -1);
        if (line.length > maxLineBytes) line = line.slice(0, maxLineBytes);
        if (line) lines.push(line);
        buf = "";
      }
      return lines.slice();
    },
    lines() { return lines; },
  };
}

export function parseJsonLine(line) {
  try { return JSON.parse(line); } catch { return null; }
}

export function collectJsonEvents(text) {
  const parser = createLineParser();
  parser.push(text || "");
  return parser.finish().map(parseJsonLine).filter(Boolean);
}
