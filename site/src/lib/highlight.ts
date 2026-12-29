/**
 * Zero-dependency, strict-CSP-safe syntax tokenizer for Go and shell snippets.
 * Produces plain token arrays rendered as React <span> nodes styled via --tok-*
 * CSS custom properties (no innerHTML, no inline styles).
 */

export type CodeLang = 'go' | 'shell' | 'plain';

export type TokenKind = 'plain' | 'kw' | 'fn' | 'type' | 'str' | 'num' | 'flag' | 'var' | 'op' | 'punct' | 'cmt';

export interface CodeToken {
  kind: TokenKind;
  text: string;
}

const GO_KEYWORDS = new Set([
  'break',
  'case',
  'chan',
  'const',
  'continue',
  'default',
  'defer',
  'else',
  'fallthrough',
  'for',
  'func',
  'go',
  'goto',
  'if',
  'import',
  'interface',
  'map',
  'package',
  'range',
  'return',
  'select',
  'struct',
  'switch',
  'type',
  'var',
  'true',
  'false',
  'nil',
]);

const GO_BUILTIN_TYPES = new Set([
  'bool',
  'byte',
  'error',
  'float32',
  'float64',
  'int',
  'int32',
  'int64',
  'rune',
  'string',
  'uint',
  'uint32',
  'uint64',
  'any',
]);

export function detectLang(title: string): CodeLang {
  const lower = title.toLowerCase();
  if (lower.includes('.go')) return 'go';
  if (lower.includes('terminal') || lower.includes('shell') || lower.includes('bash') || lower.endsWith('.sh')) {
    return 'shell';
  }
  return 'plain';
}

function push(out: CodeToken[], kind: TokenKind, text: string): void {
  if (!text) return;
  const prev = out.at(-1);
  if (prev && prev.kind === kind) {
    prev.text += text;
  } else {
    out.push({ kind, text });
  }
}

function tokenizeGo(code: string): CodeToken[] {
  const out: CodeToken[] = [];
  let i = 0;
  const n = code.length;

  while (i < n) {
    const ch = code[i] ?? '';
    const next = code[i + 1] ?? '';

    // Line comment
    if (ch === '/' && next === '/') {
      const end = code.indexOf('\n', i);
      const slice = end === -1 ? code.slice(i) : code.slice(i, end);
      push(out, 'cmt', slice);
      i += slice.length;
      continue;
    }

    // Block comment
    if (ch === '/' && next === '*') {
      const end = code.indexOf('*/', i + 2);
      const slice = end === -1 ? code.slice(i) : code.slice(i, end + 2);
      push(out, 'cmt', slice);
      i += slice.length;
      continue;
    }

    // Double-quoted or raw backtick string
    if (ch === '"' || ch === '`') {
      const quote = ch;
      let j = i + 1;
      while (j < n) {
        if (quote === '"' && code[j] === '\\') {
          j += 2;
          continue;
        }
        if (code[j] === quote) {
          j += 1;
          break;
        }
        j += 1;
      }
      push(out, 'str', code.slice(i, j));
      i = j;
      continue;
    }

    // Whitespace
    if (/\s/.test(ch)) {
      let j = i + 1;
      while (j < n && /\s/.test(code[j] ?? '')) j += 1;
      push(out, 'plain', code.slice(i, j));
      i = j;
      continue;
    }

    // Number literal
    if (/[0-9]/.test(ch)) {
      let j = i + 1;
      while (j < n && /[0-9_a-fA-Fx.]/.test(code[j] ?? '')) j += 1;
      push(out, 'num', code.slice(i, j));
      i = j;
      continue;
    }

    // Identifier / keyword / type / function call
    if (/[A-Za-z_]/.test(ch)) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_]/.test(code[j] ?? '')) j += 1;
      const word = code.slice(i, j);
      const isCall = code[j] === '(';
      const first = word[0] ?? '';

      if (GO_KEYWORDS.has(word)) {
        push(out, 'kw', word);
      } else if (isCall) {
        push(out, 'fn', word);
      } else if (GO_BUILTIN_TYPES.has(word) || (first >= 'A' && first <= 'Z')) {
        push(out, 'type', word);
      } else {
        push(out, 'plain', word);
      }
      i = j;
      continue;
    }

    // Two-character operators
    const two = code.slice(i, i + 2);
    if (
      two === ':=' ||
      two === '==' ||
      two === '!=' ||
      two === '<=' ||
      two === '>=' ||
      two === '&&' ||
      two === '||' ||
      two === '<-'
    ) {
      push(out, 'op', two);
      i += 2;
      continue;
    }

    if ('=+-*/!<>|&'.includes(ch)) {
      push(out, 'op', ch);
      i += 1;
      continue;
    }

    if ('{}()[],.;:'.includes(ch)) {
      push(out, 'punct', ch);
      i += 1;
      continue;
    }

    push(out, 'plain', ch);
    i += 1;
  }

  return out;
}

function tokenizeShell(code: string): CodeToken[] {
  const out: CodeToken[] = [];
  const lines = code.split('\n');

  lines.forEach((line, lineIdx) => {
    let i = 0;
    const n = line.length;
    let expectCmd = true;

    while (i < n) {
      const ch = line[i] ?? '';

      if (ch === '#') {
        push(out, 'cmt', line.slice(i));
        break;
      }

      if (/\s/.test(ch)) {
        let j = i + 1;
        while (j < n && /\s/.test(line[j] ?? '')) j += 1;
        push(out, 'plain', line.slice(i, j));
        i = j;
        continue;
      }

      if (ch === '"' || ch === "'") {
        const quote = ch;
        let j = i + 1;
        while (j < n && line[j] !== quote) {
          if (quote === '"' && line[j] === '\\') j += 2;
          else j += 1;
        }
        if (j < n) j += 1;
        push(out, 'str', line.slice(i, j));
        i = j;
        expectCmd = false;
        continue;
      }

      if (ch === '$') {
        let j = i + 1;
        if (line[j] === '{') {
          while (j < n && line[j] !== '}') j += 1;
          if (j < n) j += 1;
        } else {
          while (j < n && /[A-Za-z0-9_]/.test(line[j] ?? '')) j += 1;
        }
        push(out, 'var', line.slice(i, j));
        i = j;
        expectCmd = false;
        continue;
      }

      if (ch === '|' || ch === '&' || ch === ';') {
        push(out, 'op', ch);
        i += 1;
        expectCmd = true;
        continue;
      }

      let j = i;
      while (j < n && !/[\s"'|&;#]/.test(line[j] ?? '')) j += 1;
      const word = line.slice(i, j);

      if (expectCmd) {
        push(out, 'kw', word);
        expectCmd = false;
      } else if (word.startsWith('-')) {
        push(out, 'flag', word);
      } else if (/^[0-9]+$/.test(word)) {
        push(out, 'num', word);
      } else if (word.includes('://') || word.startsWith('go.ralva.dev/')) {
        push(out, 'str', word);
      } else if (/^[a-z][a-z0-9-]*$/.test(word) && !word.includes('.')) {
        push(out, 'fn', word);
      } else {
        push(out, 'plain', word);
      }
      i = j;
    }

    if (lineIdx < lines.length - 1) push(out, 'plain', '\n');
  });

  return out;
}

export function tokenize(code: string, lang: CodeLang): CodeToken[] {
  if (lang === 'go') return tokenizeGo(code);
  if (lang === 'shell') return tokenizeShell(code);
  return [{ kind: 'plain', text: code }];
}
