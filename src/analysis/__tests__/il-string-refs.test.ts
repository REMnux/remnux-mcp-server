import { describe, it, expect } from "vitest";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync, chmodSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  IL_LDSTR_SCRIPT,
  classNameFromHeader,
  ilFilterFragment,
  methodNameFromHeader,
  parseIlLdstr,
  unescapeIlLiteral,
} from "../il-string-refs.js";

// IL in the shape `ilspycmd --ilcode` prints it (ILSpy on REMnux, read from a compiled probe):
// tab indentation, `.method` headers whose name sits on a following line, a body header after
// `// Method begins at RVA`, `} // end of class Name` closing each class, and nested classes
// printed before the outer class's own methods.
const method = (header: string, name: string, body: string[], indent = "\t") => [
  `${indent}.method ${header} `,
  `${indent}\t${name}`,
  `${indent}{`,
  `${indent}\t// Method begins at RVA 0x2050`,
  `${indent}\t// Header size: 1`,
  `${indent}\t// Code size: 11 (0xb)`,
  `${indent}\t.maxstack 8`,
  "",
  ...body.map((l) => `${indent}\t${l}`),
  `${indent}}`,
];
const IL = [
  ".class public auto ansi abstract sealed beforefieldinit App.Outer",
  "\textends [mscorlib]System.Object",
  "{",
  "\t.class nested public auto ansi abstract sealed beforefieldinit Inner",
  "\t\textends [mscorlib]System.Object",
  "\t{",
  ...method("public hidebysig static", "void Run () cil managed", ['IL_0000: ldstr "secret-inner"'], "\t\t"),
  "\t} // end of class Inner",
  ...method("public hidebysig static", "void Run () cil managed", [
    'IL_0000: ldstr "secret-marker"',
    'IL_000a: ldstr "tab\\there \\"quoted\\" back\\\\slash"',
  ]),
  "\t.method public hidebysig ",
  "\t\tinstance string Name (",
  "\t\t\tint32 x",
  "\t\t) cil managed ",
  "\t{",
  "\t\t// Method begins at RVA 0x2060",
  "\t\t// Header size: 1",
  '\t\tIL_0002: ldstr "other text"',
  "\t}",
  "} // end of class App.Outer",
  ".class public auto ansi beforefieldinit Gen`1<class T>",
  "\textends [mscorlib]System.Object",
  "{",
  ...method("public hidebysig static", "void Go<class U> () cil managed", ['IL_0000: ldstr "secret-generic"']),
  "} // end of class Gen`1",
].join("\n");

describe("unescapeIlLiteral", () => {
  it("decodes ILSpy's C#-style escapes", () => {
    expect(unescapeIlLiteral('a\\tb\\n\\"c\\"\\\\d')).toBe('a\tb\n"c"\\d');
    expect(unescapeIlLiteral("\\u001b\\u00e9t\\u00e9")).toBe("\x1bété");
    expect(unescapeIlLiteral("plain")).toBe("plain");
    expect(unescapeIlLiteral("trailing\\")).toBe("trailing\\");
  });
});

describe("ilFilterFragment", () => {
  it("keeps the longest run ILSpy prints unescaped", () => {
    expect(ilFilterFragment("secret-marker")).toBe("secret-marker");
    expect(ilFilterFragment('say "hello world" now')).toBe("hello world");
    expect(ilFilterFragment("a\\bcdef")).toBe("bcdef");
    expect(ilFilterFragment('"\\')).toBe("");
  });
});

describe("classNameFromHeader", () => {
  it("drops the attributes and keeps generic parameters and quoted names", () => {
    expect(classNameFromHeader(".class public auto ansi abstract sealed beforefieldinit App.Outer")).toBe("App.Outer");
    expect(classNameFromHeader(".class nested private auto ansi Inner")).toBe("Inner");
    expect(classNameFromHeader(".class public auto ansi beforefieldinit Gen`1<class T>")).toBe("Gen`1<class T>");
    expect(classNameFromHeader(".class private auto ansi '<Module>'")).toBe("<Module>");
  });
});

describe("parseIlLdstr", () => {
  it("reads refs, counts, and completeness from the script's output", () => {
    const out = [
      'L\t.class public auto ansi App.Worker\x1f.class nested private Job\t void Run () cil managed \t IL_000a: ldstr "x\\ty"',
      "END\t7\t1\t2",
    ].join("\n");
    expect(parseIlLdstr(out)).toEqual({
      refs: [{ value: "x\ty", ilOffset: 10, method: "App.Worker/Job::Run", instruction: 'IL_000a: ldstr "x\\ty"' }],
      methodCount: 7,
      unreadableBodies: 1,
      unresolvedLdstr: 2,
      complete: true,
    });
  });

  it("output without the END line is incomplete", () => {
    expect(parseIlLdstr('L\tC\tvoid M ()\tIL_0000: ldstr "a"').complete).toBe(false);
  });
});

// The real script, with a stand-in ilspycmd that prints the IL given. POSIX shell and awk only.
describe.skipIf(process.platform === "win32")("IL_LDSTR_SCRIPT", () => {
  function run(query: string, il = IL, exit = 0): { stdout: string; status: number } {
    const dir = mkdtempSync(join(tmpdir(), "ilscan-"));
    try {
      writeFileSync(join(dir, "il.txt"), il);
      writeFileSync(join(dir, "ilspycmd"), `#!/bin/sh\ncat "${join(dir, "il.txt")}"\nexit ${exit}\n`);
      chmodSync(join(dir, "ilspycmd"), 0o755);
      try {
        const stdout = execFileSync("bash", ["-c", IL_LDSTR_SCRIPT, "t", "/x.dll", ilFilterFragment(query)], {
          env: { ...process.env, PATH: `${dir}:${process.env.PATH}` },
          encoding: "utf8",
        });
        return { stdout, status: 0 };
      } catch (e) {
        const err = e as { stdout: string; status: number };
        return { stdout: err.stdout, status: err.status };
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
  const methodsOf = (query: string) => parseIlLdstr(run(query).stdout).refs.map((r) => r.method);

  it("prints matching ldstr lines with class and method, and the counts", () => {
    const scan = parseIlLdstr(run("secret-marker").stdout);
    expect(scan.complete).toBe(true);
    expect(scan.methodCount).toBe(4);
    expect(scan.unreadableBodies).toBe(0);
    expect(scan.unresolvedLdstr).toBe(0);
    expect(scan.refs).toEqual([
      { value: "secret-marker", ilOffset: 0, method: "App.Outer::Run", instruction: 'IL_0000: ldstr "secret-marker"' },
    ]);
  });

  it("attributes a nested class's method to Outer/Inner, and the outer class's own methods to Outer", () => {
    expect(methodsOf("secret-inner")).toEqual(["App.Outer/Inner::Run"]);
    expect(methodsOf("secret-marker")).toEqual(["App.Outer::Run"]);
  });

  it("names a method whose signature spans several lines", () => {
    expect(methodsOf("other text")).toEqual(["App.Outer::Name"]);
  });

  it("keeps a generic class's name whole and drops a generic method's parameters", () => {
    expect(methodsOf("secret-generic")).toEqual(["Gen`1<class T>::Go"]);
  });

  it("matches a query with characters ILSpy escapes, by its unescaped run", () => {
    const refs = parseIlLdstr(run('"quoted"').stdout).refs;
    expect(refs.map((r) => r.value)).toEqual(['tab\there "quoted" back\\slash']);
  });

  it("counts a method body ILSpy could not read", () => {
    const bad = IL.replace(
      "\t\t// Method begins at RVA 0x2060\n\t\t// Header size: 1",
      "\t\t// Method begins at RVA 0x2060\n\t\t// Bad image format: invalid method header",
    );
    expect(bad).not.toBe(IL);
    expect(parseIlLdstr(run("secret-marker", bad).stdout).unreadableBodies).toBe(1);
  });

  it("counts an ldstr whose token ILSpy could not resolve", () => {
    const bad = IL.replace('IL_0002: ldstr "other text"', "IL_0002: ldstr /* 70000022 */");
    expect(bad).not.toBe(IL);
    expect(parseIlLdstr(run("secret-marker", bad).stdout).unresolvedLdstr).toBe(1);
  });

  it("carries an ilspycmd failure into the exit status", () => {
    expect(run("secret-marker", IL, 3).status).toBe(3);
  });
});

describe("methodNameFromHeader", () => {
  it("handles constrained generics, quoted compiler names, and plain names", () => {
    expect(methodNameFromHeader(" void Run () cil managed")).toBe("Run");
    expect(methodNameFromHeader(" void Go<([mscorlib]System.IDisposable) T> () cil managed")).toBe("Go");
    expect(methodNameFromHeader(" void '<Main>b__0_0' () cil managed")).toBe("<Main>b__0_0");
    expect(methodNameFromHeader(" instance string Name ( int32 x ) cil managed")).toBe("Name");
    expect(methodNameFromHeader(" void .ctor () cil managed")).toBe(".ctor");
  });
});

describe.skipIf(process.platform === "win32")("IL_LDSTR_SCRIPT decode errors", () => {
  function scan(il: string) {
    const dir = mkdtempSync(join(tmpdir(), "ilscan-"));
    try {
      writeFileSync(join(dir, "il.txt"), il);
      writeFileSync(join(dir, "ilspycmd"), `#!/bin/sh\ncat "${join(dir, "il.txt")}"\n`);
      chmodSync(join(dir, "ilspycmd"), 0o755);
      return parseIlLdstr(
        execFileSync("bash", ["-c", IL_LDSTR_SCRIPT, "t", "/x.dll", "x"], {
          env: { ...process.env, PATH: `${dir}:${process.env.PATH}` },
          encoding: "utf8",
        }),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  it("counts an instruction ILSpy could not decode (.emitbyte)", () => {
    const il = IL.replace('IL_0002: ldstr "other text"', "IL_0002: .emitbyte 0xfe");
    expect(il).not.toBe(IL);
    expect(scan(il).unreadableBodies).toBe(1);
  });

  it("counts a method signature ILSpy could not read", () => {
    const il = IL.replace("instance string Name (", "<bad signature> Name (");
    expect(il).not.toBe(IL);
    expect(scan(il).unreadableBodies).toBe(1);
  });

  it("a clean listing counts nothing", () => {
    expect(scan(IL).unreadableBodies).toBe(0);
  });
});
