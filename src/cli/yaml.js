// Minimal YAML subset parser/serializer for DeepSeek Harness cordis.patch.yml.
// Supports block maps/lists, plain/quoted scalars, comments, and empty [] / {}.
// Tags such as !!js are preserved as opaque strings so we can abort rather than rewrite.

function stripComment(line) {
  let out = "";
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      out += c;
      if (c === quote && line[i - 1] !== "\\") quote = null;
      continue;
    }
    if (c === "'" || c === '"') {
      quote = c;
      out += c;
      continue;
    }
    if (c === "#") break;
    out += c;
  }
  return out.replace(/\s+$/, "");
}

function indentOf(line) {
  const m = /^( *)/.exec(line);
  return m ? m[1].length : 0;
}

function parseScalar(raw) {
  const s = String(raw).trim();
  if (s === "" || s === "~" || s === "null") return null;
  if (s === "true") return true;
  if (s === "false") return false;
  if (s === "[]") return [];
  if (s === "{}") return {};
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    const inner = s.slice(1, -1);
    if (s.startsWith('"')) return inner.replace(/\\"/g, '"').replace(/\\n/g, "\n");
    return inner.replace(/''/g, "'");
  }
  if (/^-?\d+$/.test(s)) return Number(s);
  return s;
}

function parseInlineList(raw) {
  const s = raw.trim();
  if (s === "[]") return [];
  if (!(s.startsWith("[") && s.endsWith("]"))) return null;
  const inner = s.slice(1, -1).trim();
  if (!inner) return [];
  return inner.split(",").map((p) => parseScalar(p));
}

export function parseYaml(text) {
  const src = String(text || "").replace(/^\uFEFF/, "");
  if (/!![A-Za-z]/.test(src)) {
    const err = new Error("YAML contains unsupported tags");
    err.code = "YAML_UNSUPPORTED";
    throw err;
  }
  const lines = src.split(/\r?\n/);
  const items = [];
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    if (!raw.trim() || raw.trim().startsWith("#")) continue;
    const stripped = stripComment(raw);
    if (!stripped.trim()) continue;
    items.push({ indent: indentOf(stripped), text: stripped.trim(), line: i + 1 });
  }
  if (!items.length) return null;
  if (items.length === 1 && (items[0].text === "[]" || items[0].text === "{}")) {
    return items[0].text === "[]" ? [] : {};
  }

  function parseBlock(start, minIndent) {
    if (start >= items.length) return { value: null, next: start };
    const first = items[start];
    if (first.indent < minIndent) return { value: null, next: start };
    if (first.text === "[]") return { value: [], next: start + 1 };
    if (first.text === "{}") return { value: {}, next: start + 1 };
    if (first.text.startsWith("- ") || first.text === "-") {
      return parseList(start, first.indent);
    }
    return parseMap(start, first.indent);
  }

  function parseList(start, indent) {
    const arr = [];
    let i = start;
    while (i < items.length && items[i].indent === indent && (items[i].text.startsWith("- ") || items[i].text === "-")) {
      const rest = items[i].text === "-" ? "" : items[i].text.slice(2);
      i += 1;
      if (!rest) {
        const nested = parseBlock(i, indent + 1);
        arr.push(nested.value);
        i = nested.next;
        continue;
      }
      const colon = splitKey(rest);
      if (colon) {
        const obj = {};
        if (colon.value !== "") obj[colon.key] = parseValueToken(colon.value);
        else if (i < items.length && items[i].indent > indent) {
          const nested = parseBlock(i, indent + 1);
          obj[colon.key] = nested.value;
          i = nested.next;
        } else obj[colon.key] = null;
        while (i < items.length && items[i].indent > indent && !items[i].text.startsWith("- ")) {
          const nestedMap = parseMap(i, items[i].indent);
          Object.assign(obj, nestedMap.value);
          i = nestedMap.next;
        }
        arr.push(obj);
        continue;
      }
      arr.push(parseValueToken(rest));
    }
    return { value: arr, next: i };
  }

  function parseMap(start, indent) {
    const obj = {};
    let i = start;
    while (i < items.length && items[i].indent === indent && !items[i].text.startsWith("- ")) {
      const colon = splitKey(items[i].text);
      if (!colon) {
        const err = new Error("YAML parse error at line " + items[i].line);
        err.code = "YAML_PARSE";
        throw err;
      }
      i += 1;
      if (colon.value !== "") {
        obj[colon.key] = parseValueToken(colon.value);
      } else if (i < items.length && items[i].indent > indent) {
        const nested = parseBlock(i, indent + 1);
        obj[colon.key] = nested.value;
        i = nested.next;
      } else {
        obj[colon.key] = null;
      }
    }
    return { value: obj, next: i };
  }

  function parseValueToken(token) {
    const list = parseInlineList(token);
    if (list) return list;
    return parseScalar(token);
  }

  const root = parseBlock(0, 0);
  if (root.next !== items.length) {
    const err = new Error("YAML parse error: unexpected content");
    err.code = "YAML_PARSE";
    throw err;
  }
  return root.value;
}

function splitKey(text) {
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote) {
      if (c === quote) quote = null;
      continue;
    }
    if (c === "'" || c === '"') {
      quote = c;
      continue;
    }
    if (c === ":") {
      const key = text.slice(0, i).trim();
      const value = text.slice(i + 1).trim();
      if (!key) return null;
      return { key: parseScalar(key), value };
    }
  }
  return null;
}

function dumpScalar(v) {
  if (v === null || v === undefined) return "null";
  if (typeof v === "boolean" || typeof v === "number") return String(v);
  const s = String(v);
  if (s === "" || /[:#\[\]{},&*!|>'"%@`]/.test(s) || /^\s|\s$/.test(s) || s === "true" || s === "false" || s === "null") {
    return JSON.stringify(s);
  }
  return s;
}

export function dumpYaml(value, indent = 0) {
  const pad = "  ".repeat(indent);
  if (Array.isArray(value)) {
    if (!value.length) return pad + "[]\n";
    let out = "";
    for (const item of value) {
      if (item && typeof item === "object" && !Array.isArray(item)) {
        const keys = Object.keys(item);
        if (!keys.length) {
          out += pad + "- {}\n";
          continue;
        }
        const first = keys[0];
        const rest = keys.slice(1);
        const fv = item[first];
        if (fv && typeof fv === "object") {
          out += pad + "- " + first + ":\n" + dumpYaml(fv, indent + 2);
        } else {
          out += pad + "- " + first + ": " + dumpScalar(fv) + "\n";
        }
        for (const k of rest) {
          const v = item[k];
          if (v && typeof v === "object") out += pad + "  " + k + ":\n" + dumpYaml(v, indent + 2);
          else out += pad + "  " + k + ": " + dumpScalar(v) + "\n";
        }
      } else if (Array.isArray(item)) {
        out += pad + "-\n" + dumpYaml(item, indent + 1);
      } else {
        out += pad + "- " + dumpScalar(item) + "\n";
      }
    }
    return out;
  }
  if (value && typeof value === "object") {
    const keys = Object.keys(value);
    if (!keys.length) return pad + "{}\n";
    let out = "";
    for (const k of keys) {
      const v = value[k];
      if (v && typeof v === "object") out += pad + k + ":\n" + dumpYaml(v, indent + 1);
      else out += pad + k + ": " + dumpScalar(v) + "\n";
    }
    return out;
  }
  return pad + dumpScalar(value) + "\n";
}

export function findMcpEntry(doc) {
  const list = Array.isArray(doc) ? doc : (doc && Array.isArray(doc.patches) ? doc.patches : null);
  if (!list) return { list: null, index: -1, entry: null };
  const index = list.findIndex((row) => row && typeof row === "object" && row.id === "mcp");
  return { list, index, entry: index >= 0 ? list[index] : null };
}
