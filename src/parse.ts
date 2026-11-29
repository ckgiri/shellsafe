// A small shell tokenizer: enough of POSIX sh to split a command line into the commands it runs.
// Command substitutions ($(...), backticks, <(...)) are cut out, replaced by a placeholder word,
// and returned so the caller can check them too.

export const NUL = String.fromCharCode(0);
const PLACEHOLDER = new RegExp(NUL + "(\\d+)" + NUL, "g");

export interface Sub {
  src: string;
  kind: "cmd" | "proc";
}

export interface Redirect {
  op: string;
  target: string;
}

export interface Command {
  argv: string[];
  redirects: Redirect[];
}

export interface Parsed {
  pipelines: Command[][];
  subs: Sub[];
  error?: string;
}

type Tok = { t: "w"; v: string } | { t: "op"; v: string };

const TWO_CHAR_OPS = ["&&", "||", ">>", "|&", "&>", ">&", "<<", "<&", ";;", ">|"];

export function parse(src: string): Parsed {
  const subs: Sub[] = [];
  const toks: Tok[] = [];
  const n = src.length;
  let word = "";
  let inWord = false;
  let error: string | undefined;
  let i = 0;

  const push = () => {
    if (inWord) toks.push({ t: "w", v: word });
    word = "";
    inWord = false;
  };

  // Index of the ")" that closes a "(" just before `start`, or -1.
  const closeParen = (start: number): number => {
    let depth = 1;
    let quote: string | null = null;
    for (let j = start; j < n; j++) {
      const c = src[j];
      if (quote) {
        if (c === "\\" && quote !== "'") j++;
        else if (c === quote) quote = null;
        continue;
      }
      if (c === "\\") j++;
      else if (c === "'" || c === '"' || c === "`") quote = c;
      else if (c === "(") depth++;
      else if (c === ")" && --depth === 0) return j;
    }
    return -1;
  };

  // Cuts out a substitution whose body starts at `start`; returns the index after it, or -1.
  const substitute = (start: number, kind: Sub["kind"]): number => {
    const end = closeParen(start);
    if (end < 0) return -1;
    word += NUL + subs.length + NUL;
    subs.push({ src: src.slice(start, end), kind });
    inWord = true;
    return end + 1;
  };

  const backtick = (start: number): number => {
    const end = src.indexOf("`", start);
    if (end < 0) return -1;
    word += NUL + subs.length + NUL;
    subs.push({ src: src.slice(start, end), kind: "cmd" });
    inWord = true;
    return end + 1;
  };

  // $(( arithmetic )) is kept as literal text.
  const arithmetic = (at: number): number => {
    const end = src.indexOf("))", at + 3);
    const stop = end < 0 ? n : end + 2;
    word += src.slice(at, stop);
    inWord = true;
    return stop;
  };

  outer: while (i < n) {
    const c = src[i]!;

    if (c === " " || c === "\t" || c === "\r") {
      push();
      i++;
      continue;
    }
    if (c === "\n") {
      push();
      toks.push({ t: "op", v: ";" });
      i++;
      continue;
    }
    if (c === "#" && !inWord) {
      while (i < n && src[i] !== "\n") i++;
      continue;
    }
    if (c === "\\") {
      if (src[i + 1] !== "\n") word += src[i + 1] ?? "";
      inWord = inWord || src[i + 1] !== "\n";
      i += 2;
      continue;
    }
    if (c === "'") {
      const end = src.indexOf("'", i + 1);
      inWord = true;
      if (end < 0) {
        error = "Unclosed quote";
        word += src.slice(i + 1);
        break;
      }
      word += src.slice(i + 1, end);
      i = end + 1;
      continue;
    }
    if (c === '"') {
      i++;
      inWord = true;
      while (i < n && src[i] !== '"') {
        const d = src[i]!;
        if (d === "\\" && i + 1 < n && '"\\$`\n'.includes(src[i + 1]!)) {
          if (src[i + 1] !== "\n") word += src[i + 1];
          i += 2;
        } else if (d === "$" && src[i + 1] === "(") {
          const next = src[i + 2] === "(" ? arithmetic(i) : substitute(i + 2, "cmd");
          if (next < 0) {
            error = "Unclosed $(";
            break outer;
          }
          i = next;
        } else if (d === "`") {
          const next = backtick(i + 1);
          if (next < 0) {
            error = "Unclosed backtick";
            break outer;
          }
          i = next;
        } else {
          word += d;
          i++;
        }
      }
      if (i >= n) {
        error = "Unclosed quote";
        break;
      }
      i++;
      continue;
    }
    if (c === "$" && src[i + 1] === "(") {
      const next = src[i + 2] === "(" ? arithmetic(i) : substitute(i + 2, "cmd");
      if (next < 0) {
        error = "Unclosed $(";
        break;
      }
      i = next;
      continue;
    }
    if ((c === "<" || c === ">") && src[i + 1] === "(") {
      push();
      const next = substitute(i + 2, "proc");
      if (next < 0) {
        error = "Unclosed process substitution";
        break;
      }
      i = next;
      continue;
    }
    if (c === "`") {
      const next = backtick(i + 1);
      if (next < 0) {
        error = "Unclosed backtick";
        break;
      }
      i = next;
      continue;
    }
    if (";&|()<>".includes(c)) {
      // "2>" and "2>&1": the digits are a file descriptor, not a word.
      if ((c === ">" || c === "<") && inWord && /^\d+$/.test(word)) {
        word = "";
        inWord = false;
      } else push();
      const three = src.slice(i, i + 3);
      const two = src.slice(i, i + 2);
      const op = three === "&>>" ? three : TWO_CHAR_OPS.includes(two) ? two : c;
      toks.push({ t: "op", v: op });
      i += op.length;
      continue;
    }
    word += c;
    inWord = true;
    i++;
  }
  push();

  return { pipelines: group(toks), subs, error };
}

function group(toks: Tok[]): Command[][] {
  const pipelines: Command[][] = [];
  let pipe: Command[] = [];
  let cur: Command = { argv: [], redirects: [] };

  const endCommand = () => {
    if (cur.argv.length || cur.redirects.length) pipe.push(cur);
    cur = { argv: [], redirects: [] };
  };
  const endPipeline = () => {
    endCommand();
    if (pipe.length) pipelines.push(pipe);
    pipe = [];
  };

  for (let k = 0; k < toks.length; k++) {
    const tok = toks[k]!;
    if (tok.t === "w") {
      cur.argv.push(tok.v);
    } else if (tok.v === "|" || tok.v === "|&") {
      endCommand();
    } else if ([";", "&&", "||", "&", ";;", "(", ")"].includes(tok.v)) {
      endPipeline();
    } else {
      const next = toks[k + 1];
      if (next && next.t === "w") {
        cur.redirects.push({ op: tok.v, target: next.v });
        k++;
      }
    }
  }
  endPipeline();
  return pipelines;
}

/** Indexes of the substitutions referenced in a word. */
export function subIndexes(word: string): number[] {
  return [...word.matchAll(PLACEHOLDER)].map((m) => Number(m[1]));
}

/** A word with its placeholders shown as $(...) again, for messages. */
export function display(word: string, subs: Sub[]): string {
  return word.replace(PLACEHOLDER, (_, k: string) => {
    const s = subs[Number(k)];
    return s ? (s.kind === "proc" ? `<(${s.src})` : `$(${s.src})`) : "";
  });
}
