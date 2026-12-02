const encoder = new TextEncoder();

/** Compares two strings by their UTF-8 bytes. Locale-free, and the same order in every SDK. */
export function compareBytewise(a: string, b: string): number {
  const left = encoder.encode(a);
  const right = encoder.encode(b);
  const shared = Math.min(left.length, right.length);
  for (let i = 0; i < shared; i++) {
    const diff = (left[i] as number) - (right[i] as number);
    if (diff !== 0) return diff;
  }
  return left.length - right.length;
}
