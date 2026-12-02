/**
 * The finishing step shared by every platform: raw readings in, one normalised
 * value or one reason out.
 *
 * Within one source, the candidates a reader returns are an ordered fallback: a
 * candidate that does not exist is skipped, the first existing candidate whose
 * value is usable wins (so an empty, invalid or placeholder candidate falls
 * through to the next), and if none is usable the reason is the first existing
 * candidate's, or `missing` when no candidate exists.
 */

import { gate, MISSING, parseRawSmbios, walkSmbios } from "./parse/smbios.js";
import type { SmbiosFields, Verdict } from "./parse/smbios.js";
import {
  isExcludedMac,
  normaliseMachineId,
  normaliseMacBytes,
  normaliseMacText,
  normaliseSerial,
  normaliseUuidText,
} from "./parse/normalise.js";
import { UDEV_SERIAL_KEYS, udevValue } from "./parse/udev.js";
import type { RawValue, ReadFailure, ReadOutcome } from "./reading.js";
import type { HardwareSource, UnavailableReason } from "./types.js";

export type FinalizeResult =
  | { readonly ok: true; readonly value: string }
  | {
      readonly ok: false;
      readonly reason: UnavailableReason;
      readonly osCode?: string | number;
      readonly hint?: string;
    };

/** One candidate of a source: absent, usable, or present but unusable. */
interface FailureInfo {
  readonly reason: UnavailableReason;
  readonly osCode?: string | number;
  readonly hint?: string;
}

type Candidate =
  | { readonly kind: "absent" }
  | { readonly kind: "value"; readonly value: string }
  | { readonly kind: "unusable"; readonly failure: FailureInfo };

const ABSENT: Candidate = { kind: "absent" };

function fromVerdict(verdict: Verdict): Candidate {
  return verdict.ok
    ? { kind: "value", value: verdict.value }
    : { kind: "unusable", failure: { reason: verdict.reason } };
}

function failureInfo(failure: ReadFailure): FailureInfo {
  return {
    reason: failure.reason,
    ...(failure.osCode !== undefined ? { osCode: failure.osCode } : {}),
    ...(failure.hint !== undefined ? { hint: failure.hint } : {}),
  };
}

function fromFailure(failure: ReadFailure): Candidate {
  return failure.absent === true ? ABSENT : { kind: "unusable", failure: failureInfo(failure) };
}

function normaliseFor(
  source: HardwareSource,
  raw: Extract<RawValue, { kind: "text" | "bytes" }>,
): string | undefined {
  const input = raw.kind === "text" ? raw.text : raw.bytes;
  switch (source) {
    case "smbios-system-uuid":
    case "platform-uuid":
      return normaliseUuidText(input);
    case "smbios-serial":
    case "boot-disk-serial":
      return normaliseSerial(input);
    case "os-machine-id":
      return normaliseMachineId(input);
    case "permanent-mac":
      return typeof input === "string" ? normaliseMacText(input) : normaliseMacBytes(input);
  }
}

function smbiosFields(raw: Extract<RawValue, { kind: "smbios" }>): SmbiosFields {
  return walkSmbios(raw.major, raw.minor, raw.table);
}

function candidatesFor(source: HardwareSource, outcome: ReadOutcome): Candidate[] {
  if (!outcome.ok) return [fromFailure(outcome)];
  const { raw } = outcome;
  if (raw.kind === "udev") {
    if (source !== "boot-disk-serial") return [fromVerdict(MISSING)];
    return UDEV_SERIAL_KEYS.map((key) => {
      const value = udevValue(raw.text, key);
      return value === undefined ? ABSENT : fromVerdict(gate(normaliseSerial(value)));
    });
  }
  if (raw.kind === "smbios") {
    const fields = smbiosFields(raw);
    if (source === "smbios-system-uuid") return [fromVerdict(fields.systemUuid)];
    // Both serials always exist on Windows, so an unusable chain reports the
    // system serial's reason.
    if (source === "smbios-serial") return [fromVerdict(fields.systemSerial), fromVerdict(fields.boardSerial)];
    return [fromVerdict(MISSING)];
  }
  // The reader returned bytes or text; a kind that does not belong to this source has no value.
  return [fromVerdict(gate(raw.kind === "text" || raw.kind === "bytes" ? normaliseFor(source, raw) : undefined))];
}

function finalizeMac(outcomes: readonly ReadOutcome[]): FinalizeResult {
  for (const outcome of outcomes) {
    if (!outcome.ok) continue;
    const { raw } = outcome;
    const mac =
      raw.kind === "text"
        ? normaliseMacText(raw.text)
        : raw.kind === "bytes"
          ? normaliseMacBytes(raw.bytes)
          : undefined;
    // An interface that fails any test is skipped, never an error.
    if (mac !== undefined && !isExcludedMac(mac)) return { ok: true, value: mac };
  }
  const failure = outcomes.find((outcome): outcome is ReadFailure => !outcome.ok);
  // A listing that failed outright is reported; a listing with nothing eligible is `missing`.
  return failure !== undefined && failure.absent !== true
    ? { ok: false, ...failureInfo(failure) }
    : { ok: false, reason: "missing" };
}

/**
 * Turns the raw candidates a reader returned for `source` into one value or one
 * reason.
 */
export function finalizeSource(
  source: HardwareSource,
  outcomes: readonly ReadOutcome[],
): FinalizeResult {
  const first = outcomes[0];
  // A source that does not exist here is reported as such, not as a candidate.
  if (first !== undefined && !first.ok && first.reason === "not-on-this-platform") {
    return { ok: false, ...failureInfo(first) };
  }
  if (source === "permanent-mac") return finalizeMac(outcomes);

  let firstUnusable: Extract<Candidate, { kind: "unusable" }> | undefined;
  for (const outcome of outcomes) {
    for (const candidate of candidatesFor(source, outcome)) {
      if (candidate.kind === "value") return { ok: true, value: candidate.value };
      if (candidate.kind === "unusable") firstUnusable ??= candidate;
    }
  }
  return firstUnusable === undefined
    ? { ok: false, reason: "missing" }
    : { ok: false, ...firstUnusable.failure };
}

/** Parses a raw `RawSMBIOSData` buffer for tests and for readers that hand over the whole buffer. */
export function smbiosFromRaw(raw: Uint8Array): SmbiosFields {
  const parsed = parseRawSmbios(raw);
  return parsed === undefined
    ? { systemUuid: MISSING, systemSerial: MISSING, boardSerial: MISSING }
    : walkSmbios(parsed.major, parsed.minor, parsed.table);
}
