/**
 * Linux reader: plain file reads under injectable roots. No dependency, no
 * subprocess, no `PATH` lookup.
 *
 * Only I/O and device-tree traversal happen here. The text that comes back is
 * parsed, normalised and checked for placeholders by `finalize.ts`.
 */

import { compareBytewise } from "./bytewise.js";
import { failure } from "./reading.js";
import type { ReadFailure, ReadOutcome, SourceReader } from "./reading.js";
import type { HardwareSource, UnavailableReason } from "./types.js";

/** The slice of `node:fs` the reader uses, so tests can substitute an in-memory tree. */
export interface LinuxFs {
  /** Throws an error carrying a Node `code` on failure. */
  readText(path: string): string;
  /** Entry names of a directory. Throws on failure. */
  list(path: string): string[];
  /** Resolves symlinks. Throws on failure. */
  realpath(path: string): string;
  exists(path: string): boolean;
}

/** The roots the reader reads under. Defaults are the real ones; tests inject a fixture tree. */
export interface LinuxPaths {
  readonly sys: string;
  readonly proc: string;
  readonly run: string;
  readonly etc: string;
  readonly varDir: string;
}

export const DEFAULT_LINUX_PATHS: LinuxPaths = {
  sys: "/sys",
  proc: "/proc",
  run: "/run",
  etc: "/etc",
  varDir: "/var",
};

/** Roots that all live under one directory, which is how a materialised fixture tree is laid out. */
export function linuxPathsUnder(root: string): LinuxPaths {
  const base = root.replace(/\/+$/, "");
  return {
    sys: `${base}/sys`,
    proc: `${base}/proc`,
    run: `${base}/run`,
    etc: `${base}/etc`,
    varDir: `${base}/var`,
  };
}

/** Depth bound for walking `slaves/` links: a real device stack is a handful deep. */
const MAX_DEVICE_STACK_DEPTH = 16;

const DEVICE_NUMBER = /^\d+:\d+$/;

function errorCode(error: unknown): string | undefined {
  if (typeof error !== "object" || error === null) return undefined;
  const { code } = error as { code?: unknown };
  return typeof code === "string" ? code : undefined;
}

/** Maps a file-system error to the one reason it stands for. */
export function reasonForFsError(error: unknown): ReadFailure {
  const code = errorCode(error);
  let reason: UnavailableReason;
  if (code === "EACCES" || code === "EPERM") reason = "permission-denied";
  else if (code === "ENOENT" || code === "ENOTDIR") reason = "missing";
  else reason = "io-error";
  return reason === "io-error" && code !== undefined
    ? { ok: false, reason, osCode: code }
    : { ok: false, reason };
}

function baseName(path: string): string {
  const index = path.lastIndexOf("/");
  return index < 0 ? path : path.slice(index + 1);
}

function parentOf(path: string): string {
  const index = path.lastIndexOf("/");
  return index <= 0 ? "/" : path.slice(0, index);
}

export class LinuxReader implements SourceReader {
  readonly platform = "linux" as const;

  constructor(
    private readonly fs: LinuxFs,
    private readonly paths: LinuxPaths = DEFAULT_LINUX_PATHS,
  ) {}

  read(source: HardwareSource): readonly ReadOutcome[] {
    switch (source) {
      case "boot-disk-serial":
        return this.readBootDiskSerial();
      case "permanent-mac":
        return this.readPermanentMac();
      case "smbios-system-uuid":
        return [this.readFile(`${this.paths.sys}/class/dmi/id/product_uuid`)];
      case "smbios-serial":
        return [
          this.readFile(`${this.paths.sys}/class/dmi/id/product_serial`),
          this.readFile(`${this.paths.sys}/class/dmi/id/board_serial`),
        ];
      case "os-machine-id":
        return [
          this.readFile(`${this.paths.etc}/machine-id`),
          this.readFile(`${this.paths.varDir}/lib/dbus/machine-id`),
        ];
      case "platform-uuid":
        return failure("not-on-this-platform");
    }
  }

  private readFile(path: string, kind: "text" | "udev" = "text"): ReadOutcome {
    try {
      return { ok: true, raw: { kind, text: this.fs.readText(path) } };
    } catch (error) {
      return reasonForFsError(error);
    }
  }

  /** `maj:min` of the filesystem mounted at `/`, from the last such line of mountinfo. */
  private rootDeviceNumber(): string | ReadFailure {
    let text: string;
    try {
      text = this.fs.readText(`${this.paths.proc}/self/mountinfo`);
    } catch (error) {
      return reasonForFsError(error);
    }
    let found: string | undefined;
    for (const line of text.split("\n")) {
      const fields = line.split(" ");
      // id parent major:minor root mount-point ...
      if (fields.length < 5 || fields[4] !== "/") continue;
      const device = fields[2];
      if (device !== undefined && DEVICE_NUMBER.test(device)) found = device;
    }
    return found ?? { ok: false, reason: "missing" };
  }

  /**
   * Follows a device down to the physical disk: a partition resolves to its
   * parent disk, and a dm or md device to the first of its `slaves/` (sorted
   * bytewise), repeatedly.
   */
  private physicalDisk(deviceNumber: string): string | ReadFailure {
    let device: string;
    try {
      device = this.fs.realpath(`${this.paths.sys}/dev/block/${deviceNumber}`);
    } catch (error) {
      return reasonForFsError(error);
    }
    for (let depth = 0; depth < MAX_DEVICE_STACK_DEPTH; depth++) {
      if (this.fs.exists(`${device}/partition`)) device = parentOf(device);
      let slaves: string[];
      try {
        slaves = this.fs.list(`${device}/slaves`);
      } catch (error) {
        const failed = reasonForFsError(error);
        // A device with no `slaves/` directory is simply a leaf.
        return failed.reason === "missing" ? device : failed;
      }
      const first = [...slaves].sort(compareBytewise)[0];
      if (first === undefined) return device;
      try {
        device = this.fs.realpath(`${device}/slaves/${first}`);
      } catch (error) {
        return reasonForFsError(error);
      }
    }
    return { ok: false, reason: "io-error" };
  }

  private readBootDiskSerial(): readonly ReadOutcome[] {
    const deviceNumber = this.rootDeviceNumber();
    if (typeof deviceNumber !== "string") return [deviceNumber];
    const disk = this.physicalDisk(deviceNumber);
    if (typeof disk !== "string") return [disk];

    let diskNumber: string;
    try {
      diskNumber = this.fs.readText(`${disk}/dev`).trim();
    } catch (error) {
      return [reasonForFsError(error)];
    }
    if (!DEVICE_NUMBER.test(diskNumber)) return [{ ok: false, reason: "missing" }];

    const outcomes: ReadOutcome[] = [
      this.readFile(`${this.paths.run}/udev/data/b${diskNumber}`, "udev"),
    ];
    const controller = /^(nvme\d+)n\d+$/.exec(baseName(disk))?.[1];
    if (controller !== undefined) {
      outcomes.push(this.readFile(`${this.paths.sys}/class/nvme/${controller}/serial`));
    }
    return outcomes;
  }

  /**
   * Hardware-assigned (`addr_assign_type` 0) network interfaces that sit on a
   * device that is not USB, sorted by name. The finishing step takes the first
   * whose address is neither all-zero nor broadcast.
   */
  private readPermanentMac(): readonly ReadOutcome[] {
    const netRoot = `${this.paths.sys}/class/net`;
    let names: string[];
    try {
      names = this.fs.list(netRoot);
    } catch (error) {
      return [reasonForFsError(error)];
    }
    const outcomes: ReadOutcome[] = [];
    for (const name of [...names].sort(compareBytewise)) {
      if (name === "lo") continue;
      const dir = `${netRoot}/${name}`;
      if (!this.isPermanentHardwareInterface(dir)) continue;
      outcomes.push(this.readFile(`${dir}/address`));
    }
    return outcomes.length > 0 ? outcomes : [{ ok: false, reason: "missing" }];
  }

  private isPermanentHardwareInterface(dir: string): boolean {
    let assignType: string;
    try {
      assignType = this.fs.readText(`${dir}/addr_assign_type`).trim();
    } catch {
      return false;
    }
    if (assignType !== "0" || !this.fs.exists(`${dir}/device`)) return false;
    try {
      return baseName(this.fs.realpath(`${dir}/device/subsystem`)) !== "usb";
    } catch {
      // No subsystem link: nothing says it is USB.
      return true;
    }
  }
}
