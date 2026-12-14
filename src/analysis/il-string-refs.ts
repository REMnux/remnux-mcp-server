/**
 * String references in .NET assemblies, read from IL.
 *
 * radare2 cannot answer the question for managed code: IL loads a string with `ldstr <token>`,
 * an index into the #US heap, not an address, so `axt` finds nothing and a negative would be
 * false. ILSpy's `ilspycmd --ilcode` prints every method's IL with the literal inlined
 * (`IL_0006: ldstr "text"`), which shows directly which methods load a string.
 */

/**
 * The shell script the handler runs inside REMnux: $1 is the assembly, $2 the filter fragment,
 * passed to awk through the environment (awk -v would interpret backslashes in it). awk first
 * turns ILSpy's indentation tabs into spaces, so a tab only ever separates the fields this
 * script prints. It keeps only `ldstr` lines that contain the fragment, each prefixed with
 * the enclosing class headers (outermost first, separated by \x1f; ILSpy closes each class
 * with `} // end of class Name`) and the method header, so the output stays small on large
 * assemblies. The END line reports three counts. The first is the methods ILSpy printed, which
 * tells "no method loads it" apart from "ILSpy printed nothing". The second is bodies ILSpy
 * could not read: it then prints `// <error>` instead of `// Header size:` after
 * `// Method begins at RVA`, an instruction it could not decode (`.emitbyte`), or a method
 * signature it could not read (`<bad signature>`). The third is `ldstr` lines without a
 * literal, an unresolved #US token. Either of the last two means a string load may be
 * missing from the output.
 * `pipefail` carries an ilspycmd failure into the exit code.
 */
export const IL_LDSTR_SCRIPT = [
  "set -o pipefail",
  'ilspycmd --ilcode "$1" 2>/dev/null | Q="$2" awk \'',
  '  { gsub(/\\t/, " ") }',
  '  /\\.emitbyte |<bad signature>/ { unreadable++ }',
  '  body { if ($0 ~ /^[[:space:]]*$/) next; if ($0 !~ /\\/\\/ Header size:/) unreadable++; body = 0 }',
  '  /^[[:space:]]*\\.class / { depth++; stack[depth] = $0; next }',
  '  /^[[:space:]]*} \\/\\/ end of class / { if (depth > 0) depth--; next }',
  '  /^[[:space:]]*\\.method / { methods++; inm = 1; h = $0; if (index($0, "(")) { meth = h; inm = 0 }; next }',
  '  inm { h = h " " $0; if (index($0, "(")) { meth = h; inm = 0 }; next }',
  '  /\\/\\/ Method begins at RVA/ { body = 1; next }',
  '  / ldstr / {',
  '    if ($0 !~ / ldstr "/) { badldstr++; next }',
  '    if (index($0, ENVIRON["Q"])) {',
  '      cls = ""; for (i = 1; i <= depth; i++) cls = cls (i > 1 ? "\\037" : "") stack[i]',
  '      print "L\\t" cls "\\t" meth "\\t" $0',
  "    }",
  "  }",
  '  END { print "END\\t" methods + 0 "\\t" unreadable + 0 "\\t" badldstr + 0 }',
  "'",
].join("\n");

/**
 * The longest run of the query that ILSpy prints unchanged inside a literal: printable ASCII
 * other than `"` and `\`, which it escapes. An empty result matches every ldstr line.
 */
export function ilFilterFragment(query: string): string {
  let best = "";
  for (const run of query.split(/[^\x20-\x7e]|["\\]/)) if (run.length > best.length) best = run;
  return best;
}

/** Decode the body of an IL string literal as ILSpy writes it (C#-style escapes). */
export function unescapeIlLiteral(body: string): string {
  const simple: Record<string, string> = { n: "\n", r: "\r", t: "\t", "0": "\0", a: "\x07", b: "\b", f: "\f", v: "\v", '"': '"', "\\": "\\", "'": "'" };
  let out = "";
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (c !== "\\" || i + 1 >= body.length) {
      out += c;
      continue;
    }
    const n = body[i + 1];
    if (n === "u" && /^[0-9a-fA-F]{4}$/.test(body.slice(i + 2, i + 6))) {
      out += String.fromCharCode(parseInt(body.slice(i + 2, i + 6), 16));
      i += 5;
    } else if (n === "x" && /^[0-9a-fA-F]{1,4}/.test(body.slice(i + 2))) {
      const hex = /^[0-9a-fA-F]{1,4}/.exec(body.slice(i + 2))![0];
      out += String.fromCharCode(parseInt(hex, 16));
      i += 1 + hex.length;
    } else if (n in simple) {
      out += simple[n];
      i += 1;
    } else {
      out += c;
    }
  }
  return out;
}

export interface IlStringRef {
  /** The decoded string the instruction loads. */
  value: string;
  /** IL offset within the method (the N of IL_N). */
  ilOffset: number;
  /** `Class::Method`, as far as the IL header names them. */
  method: string;
  /** The instruction as ILSpy printed it. */
  instruction: string;
}

export interface IlScan {
  refs: IlStringRef[];
  /** Methods ILSpy printed; 0 (or a missing END line) means ILSpy produced no usable IL. */
  methodCount: number;
  /** Method bodies ILSpy could not read; their string loads are unknown. */
  unreadableBodies: number;
  /** `ldstr` instructions printed without a literal (an unresolved #US token). */
  unresolvedLdstr: number;
  /** Whether the END line arrived, so the output was not cut short. */
  complete: boolean;
}

/** ilasm class attributes that precede the name on a `.class` line. */
const CLASS_KEYWORDS = new Set([
  ".class", "public", "private", "nested", "assembly", "family", "famandassem", "famorassem", "auto", "ansi",
  "unicode", "autochar", "sealed", "abstract", "beforefieldinit", "interface", "sequential", "explicit",
  "serializable", "specialname", "rtspecialname", "import", "windowsruntime", "static",
]);

/** The class name on a `.class` header line, generic parameters included (`Gen\`1<class T>`). */
export function classNameFromHeader(header: string): string {
  const tokens = header.trim().split(/\s+/);
  let i = 0;
  while (i < tokens.length && CLASS_KEYWORDS.has(tokens[i])) i++;
  const rest: string[] = [];
  for (; i < tokens.length && tokens[i] !== "extends" && tokens[i] !== "implements"; i++) rest.push(tokens[i]);
  return rest.join(" ").replace(/^'(.*)'$/, "$1");
}

/**
 * The method name in a `.method` header. Quoted names (`'<Main>b__0_0'`, compiler-generated)
 * are kept whole, and generic parameter lists, which can contain parentheses
 * (`Go<([mscorlib]System.IDisposable) T>`), are removed before the parameter list is found.
 */
export function methodNameFromHeader(header: string): string {
  const quoted: string[] = [];
  let text = header.replace(/'(?:[^'\\]|\\.)*'/g, (q) => `\u0000${quoted.push(q.slice(1, -1)) - 1}\u0000`);
  for (let prev = ""; prev !== text; ) {
    prev = text;
    text = text.replace(/<[^<>]*>/g, "");
  }
  const paren = text.indexOf("(");
  const tokens = (paren < 0 ? text : text.slice(0, paren)).trim().split(/\s+/);
  const last = tokens[tokens.length - 1] ?? "";
  return last.replace(/\u0000(\d+)\u0000/g, (_, i: string) => quoted[Number(i)]);
}

/** Parse the output of {@link IL_LDSTR_SCRIPT}. */
export function parseIlLdstr(stdout: string): IlScan {
  const refs: IlStringRef[] = [];
  let methodCount = 0;
  let unreadableBodies = 0;
  let unresolvedLdstr = 0;
  let complete = false;
  for (const line of stdout.split("\n")) {
    if (line.startsWith("END\t")) {
      const [, m = "0", u = "0", b = "0"] = line.split("\t");
      methodCount = Number(m) || 0;
      unreadableBodies = Number(u) || 0;
      unresolvedLdstr = Number(b) || 0;
      complete = true;
      continue;
    }
    if (!line.startsWith("L\t")) continue;
    const [, classes = "", header = "", instr = ""] = line.split("\t");
    const m = /IL_([0-9a-fA-F]+):\s*ldstr\s+"(.*)"\s*$/.exec(instr);
    if (!m) continue;
    const cls = classes.split("\x1f").filter(Boolean).map(classNameFromHeader).join("/");
    const name = methodNameFromHeader(header);
    refs.push({
      value: unescapeIlLiteral(m[2]),
      ilOffset: parseInt(m[1], 16),
      method: cls && name ? `${cls}::${name}` : name || cls,
      instruction: instr.trim(),
    });
  }
  return { refs, methodCount, unreadableBodies, unresolvedLdstr, complete };
}
