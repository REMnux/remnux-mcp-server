/**
 * Cut decoded output to `max` UTF-16 code units without splitting a character: when the cut
 * falls between the two halves of a surrogate pair (an emoji, for example), the unpaired high
 * half is dropped too rather than left as an invalid character.
 */
export function truncateOutput(text: string, max: number): string {
  if (text.length <= max) return text;
  const cut = text.slice(0, max);
  const last = cut.charCodeAt(cut.length - 1);
  return last >= 0xd800 && last <= 0xdbff ? cut.slice(0, -1) : cut;
}
