export const PLACEHOLDER_STRINGS: ReadonlySet<string>;
export function isPlaceholder(value: string): boolean;
export type BootDiskClass =
  | { class: "value"; serial: string }
  | { class: "missing"; why: string }
  | { class: "placeholder"; serial: string };
export function expectedBootDiskClass(descriptor: Uint8Array): BootDiskClass;
