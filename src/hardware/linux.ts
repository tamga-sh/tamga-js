/**
 * Linux reader: plain file reads under injectable roots. No dependency, no
 * subprocess, no `PATH` lookup.
 *
 * Only I/O and device-tree traversal happen here. The text that comes back is
 * parsed, normalised and checked for placeholders by `finalize.ts`.
 */

import { compareBytewise } from "./bytewise.js";
import { asciiString, asciiTrim, toBytes } from "./parse/ascii.js";
import { failure } from "./reading.js";
import type { ReadFailure, ReadOutcome, SourceReader } from "./reading.js";
import type { HardwareSource } from "./types.js";

/** The slice of `node:fs` the reader uses, so tests can substitute an in-memory tree. */
export interface LinuxFs {
  /** Throws an error carrying a Node `code` on failure. */
  readText(path: string): string;
  /** Entry names of a directory. Throws on failure. */
  list(path: string): string[];
  /** Resolves symlinks. Throws on failure. */
  realpath(path: string): string;
  /** The target of a symlink, unresolved. Throws if the path is not a symlink. */
  readlink(path: string): string;
  exists(path: string): boolean;
  /** True only for a directory (following symlinks). */
  isDirectory(path: string): boolean;
}

/** The slice of `node:fs` that {@link linuxFsFromNode} needs. */
export interface NodeFsLike {
  readFileSync(path: string, encoding: "utf8"): string;
  readdirSync(path: string): string[];
  realpathSync(path: string): string;
  readlinkSync(path: string): string;
  existsSync(path: string): boolean;
  statSync(path: string): { isDirectory(): boolean };
}

/** Adapts `node:fs` to the reader's file-system interface. */
export function linuxFsFromNode(fs: NodeFsLike): LinuxFs {
  return {
    readText: (path) => fs.readFileSync(path, "utf8"),
    list: (path) => fs.readdirSync(path),
    realpath: (path) => fs.realpathSync(path),
    readlink: (path) => fs.readlinkSync(path),
    exists: (path) => fs.existsSync(path),
    isDirectory: (path) => {
      try {
        return fs.statSync(path).isDirectory();
      } catch {
        return false;
      }
    },
  };
}

/**
 * The one injectable root prefix: `/sys`, `/run`, `/proc`, `/etc` and `/var`
 * are read as `<root>/sys` and so on. `""` (or `"/"`) is the real root.
 */
export interface LinuxPaths {
  readonly sys: string;
  readonly proc: string;
  readonly run: string;
  readonly etc: string;
  readonly varDir: string;
}

export function linuxPathsUnder(root: string = ""): LinuxPaths {
  const base = root.replace(/\/+$/, "");
  return {
    sys: `${base}/sys`,
    proc: `${base}/proc`,
    run: `${base}/run`,
    etc: `${base}/etc`,
    varDir: `${base}/var`,
  };
}

export const DEFAULT_LINUX_PATHS: LinuxPaths = linuxPathsUnder("");

/** More steps than this down a device chain is a loop or an absurd stack: an `io-error`. */
const MAX_DEVICE_CHAIN_STEPS = 32;

const DEVICE_NUMBER = /^\d+:\d+$/;

function errorCode(error: unknown): string | undefined {
  if (typeof error !== "object" || error === null) return undefined;
  const { code } = error as { code?: unknown };
  return typeof code === "string" ? code : undefined;
}

/** Maps a file-system error to the one reason it stands for. */
export function reasonForFsError(error: unknown): ReadFailure {
  const code = errorCode(error);
  if (code === "EACCES" || code === "EPERM") return { ok: false, reason: "permission-denied" };
  // The file or object does not exist: `missing`, and absent from an ordered fallback.
  if (code === "ENOENT" || code === "ENOTDIR") return { ok: false, reason: "missing", absent: true };
  return code !== undefined ? { ok: false, reason: "io-error", osCode: code } : { ok: false, reason: "io-error" };
}

/** Trims the six ASCII whitespace bytes only: `String.prototype.trim` would also strip U+00A0 and more. */
function asciiTrimmed(text: string): string {
  return asciiString(asciiTrim(toBytes(text)));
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
   * Follows a device down to the physical disk, one hop per step. A directory
   * holding a `partition` file is a partition (continue with its parent); one
   * holding a `dm` or `md` subdirectory is a stacked device (continue with the
   * first of its `slaves/`, sorted bytewise); anything else is the disk.
   * Devices are recognised by those markers, never by name.
   */
  private physicalDisk(deviceNumber: string): string | ReadFailure {
    let device: string;
    try {
      device = this.fs.realpath(`${this.paths.sys}/dev/block/${deviceNumber}`);
    } catch (error) {
      return reasonForFsError(error);
    }
    // A hop (partition to parent, or stacked device to slave) is one step.
    for (let hops = 0; hops <= MAX_DEVICE_CHAIN_STEPS; hops++) {
      if (this.fs.exists(`${device}/partition`)) {
        device = parentOf(device);
        continue;
      }
      if (!this.fs.isDirectory(`${device}/dm`) && !this.fs.isDirectory(`${device}/md`)) return device;
      let slaves: string[];
      try {
        slaves = this.fs.list(`${device}/slaves`);
      } catch (error) {
        return reasonForFsError(error);
      }
      const first = [...slaves].sort(compareBytewise)[0];
      if (first === undefined) return { ok: false, reason: "missing" };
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
      diskNumber = asciiTrimmed(this.fs.readText(`${disk}/dev`));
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
   * device that is not USB, sorted by name, each with its `address` file. An
   * interface with no readable address is skipped. The finishing step takes
   * the first whose address is a valid MAC that is neither all-zero nor
   * broadcast.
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
      const address = this.readFile(`${dir}/address`);
      // An interface that fails any test is skipped, never an error.
      if (address.ok) outcomes.push(address);
    }
    return outcomes.length > 0 ? outcomes : [{ ok: false, reason: "missing", absent: true }];
  }

  private isPermanentHardwareInterface(dir: string): boolean {
    let assignType: string;
    try {
      assignType = asciiTrimmed(this.fs.readText(`${dir}/addr_assign_type`));
    } catch {
      return false;
    }
    if (assignType !== "0") return false;
    try {
      // `device` must be a symlink (virtual interfaces have none), and so must
      // its `subsystem`, whose target must not end in `usb`.
      this.fs.readlink(`${dir}/device`);
      return baseName(this.fs.readlink(`${dir}/device/subsystem`)) !== "usb";
    } catch {
      return false;
    }
  }
}
