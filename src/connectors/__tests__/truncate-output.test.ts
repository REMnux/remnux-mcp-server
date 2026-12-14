import { describe, it, expect } from "vitest";
import { truncateOutput } from "../truncate-output.js";

describe("truncateOutput", () => {
  it("leaves short text alone and cuts long text at the limit", () => {
    expect(truncateOutput("abc", 5)).toBe("abc");
    expect(truncateOutput("abcdef", 4)).toBe("abcd");
  });

  it("drops a half surrogate pair rather than leaving an invalid character", () => {
    const text = "abc\u{1F600}def"; // the emoji is two UTF-16 code units at indexes 3 and 4
    expect(truncateOutput(text, 4)).toBe("abc");
    expect(truncateOutput(text, 5)).toBe("abc\u{1F600}");
  });
});
