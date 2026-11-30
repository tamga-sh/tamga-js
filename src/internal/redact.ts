/**
 * Keeps credentials out of `console.log`, `util.inspect`, `JSON.stringify` and
 * object spread.
 *
 * The secret fields stay readable as ordinary properties, because the
 * transport reads them, but they are defined non-enumerable, so nothing that
 * walks the object's keys sees them. A non-enumerable `toJSON` and the Node and
 * Deno custom-inspect hooks then render the same object with each secret
 * replaced by {@link REDACTED}, so a log line still shows that a secret exists.
 */

export const REDACTED = "***";

const NODE_INSPECT = Symbol.for("nodejs.util.inspect.custom");
const DENO_INSPECT = Symbol.for("Deno.customInspect");

/** The visible (enumerable) properties of `target` plus each present secret as `***`. */
function redactedView(
  target: object,
  secretKeys: readonly string[],
): Record<string, unknown> {
  const view: Record<string, unknown> = { ...(target as Record<string, unknown>) };
  for (const key of secretKeys) {
    const value = (target as Record<string, unknown>)[key];
    if (value !== undefined && value !== null) view[key] = REDACTED;
  }
  return view;
}

/**
 * Hides `secretKeys` on `target` **in place** and installs the redacting
 * `toJSON` / inspect hooks. Returns `target`.
 *
 * Mutating is deliberate for objects this SDK just parsed off the wire. For
 * caller-supplied objects use {@link protectedCopy}.
 */
export function protectSecrets<T extends object>(target: T, secretKeys: readonly string[]): T {
  for (const key of secretKeys) {
    const descriptor = Object.getOwnPropertyDescriptor(target, key);
    if (descriptor === undefined) continue;
    Object.defineProperty(target, key, { ...descriptor, enumerable: false });
  }
  const render = (): Record<string, unknown> => redactedView(target, secretKeys);
  const hidden = { enumerable: false, configurable: true, writable: true } as const;
  Object.defineProperty(target, "toJSON", { ...hidden, value: render });
  Object.defineProperty(target, NODE_INSPECT, { ...hidden, value: render });
  Object.defineProperty(target, DENO_INSPECT, { ...hidden, value: render });
  return target;
}

/** {@link protectSecrets} on a shallow copy, leaving the caller's object untouched. */
export function protectedCopy<T extends object>(source: T, secretKeys: readonly string[]): T {
  return protectSecrets({ ...source }, secretKeys);
}
