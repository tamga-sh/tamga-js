/**
 * What the Linux reader reports when the file system refuses or fails, which the
 * shared tree vectors cannot materialise (tests may run as root).
 */

import { describe, expect, it } from "vitest";

import { LinuxReader, linuxPathsUnder, reasonForFsError } from "../src/hardware/linux.js";
import type { LinuxFs } from "../src/hardware/linux.js";

const err = (code?: string): Error => Object.assign(new Error("fs"), code === undefined ? {} : { code });

/** An in-memory file system: files, directory listings, symlink targets, and per-path errors. */
function memoryFs(
  spec: {
    files?: Record<string, string>;
    dirs?: Record<string, string[]>;
    real?: Record<string, string>;
    links?: Record<string, string>;
    fail?: Record<string, string | undefined>;
  } = {},
): LinuxFs {
  const failFor = (path: string): void => {
    if (path in (spec.fail ?? {})) throw err(spec.fail?.[path]);
  };
  const files = spec.files ?? {};
  return {
    readText(path) {
      failFor(path);
      const text = files[path];
      if (text === undefined) throw err("ENOENT");
      return text;
    },
    list(path) {
      failFor(path);
      const entries = spec.dirs?.[path];
      if (entries === undefined) throw err("ENOENT");
      return entries;
    },
    realpath(path) {
      failFor(path);
      return spec.real?.[path] ?? path;
    },
    readlink(path) {
      failFor(path);
      const target = spec.links?.[path];
      if (target === undefined) throw err("EINVAL");
      return target;
    },
    exists: (path) => path in files || path in (spec.dirs ?? {}),
    isDirectory: (path) => path in (spec.dirs ?? {}),
  };
}

const paths = linuxPathsUnder("");
const MOUNTINFO = "28 1 8:1 / / rw - ext4 /dev/root rw\n";

describe("reasonForFsError", () => {
  it("maps the error code to the one reason it stands for", () => {
    expect(reasonForFsError(err("EACCES"))).toEqual({ ok: false, reason: "permission-denied" });
    expect(reasonForFsError(err("EPERM"))).toEqual({ ok: false, reason: "permission-denied" });
    expect(reasonForFsError(err("ENOENT"))).toEqual({ ok: false, reason: "missing", absent: true });
    expect(reasonForFsError(err("ENOTDIR"))).toEqual({ ok: false, reason: "missing", absent: true });
    expect(reasonForFsError(err("EIO"))).toEqual({ ok: false, reason: "io-error", osCode: "EIO" });
  });

  it("is an io-error without a code when the error carries none", () => {
    expect(reasonForFsError(err())).toEqual({ ok: false, reason: "io-error" });
    expect(reasonForFsError("not an error")).toEqual({ ok: false, reason: "io-error" });
  });
});

describe("single-file sources", () => {
  it("reports a refused product_uuid as permission-denied (the root-only SMBIOS case)", () => {
    const fs = memoryFs({ fail: { "/sys/class/dmi/id/product_uuid": "EACCES" } });
    expect(new LinuxReader(fs, paths).read("smbios-system-uuid")).toEqual([
      { ok: false, reason: "permission-denied" },
    ]);
  });

  it("returns both serial files and both machine-id files, in order", () => {
    const reader = new LinuxReader(memoryFs({ files: { "/etc/machine-id": "x" } }), paths);
    expect(reader.read("smbios-serial")).toHaveLength(2);
    expect(reader.read("os-machine-id")).toHaveLength(2);
  });

  it("reports platform-uuid as not on this platform", () => {
    expect(new LinuxReader(memoryFs(), paths).read("platform-uuid")).toEqual([
      { ok: false, reason: "not-on-this-platform" },
    ]);
  });
});

describe("boot-disk-serial failures", () => {
  it("reports an unreadable mountinfo", () => {
    const fs = memoryFs({ fail: { "/proc/self/mountinfo": "EACCES" } });
    expect(new LinuxReader(fs, paths).read("boot-disk-serial")).toEqual([
      { ok: false, reason: "permission-denied" },
    ]);
  });

  it("reads a mountinfo of any size: a long one must not make boot-disk-serial fall back to the MAC", () => {
    // 3000 mounts is well over 100 KB; the real root is the last line.
    const filler = Array.from(
      { length: 3000 },
      (_, i) => `${100 + i} 28 0:${100 + i} / /mnt/volume-${i} rw,relatime shared:${i} - tmpfs tmpfs rw\n`,
    ).join("");
    const mountinfo = `${filler}${MOUNTINFO}`;
    expect(mountinfo.length).toBeGreaterThan(100_000);
    const fs = memoryFs({
      files: { "/proc/self/mountinfo": mountinfo, "/disk/dev": "8:0\n", "/run/udev/data/b8:0": "E:ID_SERIAL_SHORT=SN-1\n" },
      real: { "/sys/dev/block/8:1": "/disk" },
    });
    const [udev] = new LinuxReader(fs, paths).read("boot-disk-serial");
    expect(udev).toEqual({ ok: true, raw: { kind: "udev", text: "E:ID_SERIAL_SHORT=SN-1\n" } });
  });

  it("finds the root line when another field holds a non-breaking space or other Unicode whitespace", () => {
    // mountinfo escapes only space, tab, newline and backslash, so U+00A0 and friends appear raw.
    const mountinfo = [
      "36 35 9:9 /a\u00a0b /mnt/x\u2003y rw - ext4 /dev/sdz1 rw",
      "36 35 8:1 /a\u00a0b / rw - ext4 /dev/sda1 rw",
      "37 35 9:8 /\u00a0 /srv rw - ext4 /dev/sdz2 rw",
    ].join("\n");
    const fs = memoryFs({
      files: { "/proc/self/mountinfo": mountinfo, "/disk/dev": "8:0\n", "/run/udev/data/b8:0": "E:ID_SERIAL_SHORT=SN-1\n" },
      real: { "/sys/dev/block/8:1": "/disk" },
    });
    expect(new LinuxReader(fs, paths).read("boot-disk-serial")[0]).toMatchObject({ ok: true });
  });

  it("does not treat a mount point of non-breaking space as the root", () => {
    const fs = memoryFs({ files: { "/proc/self/mountinfo": "36 35 8:1 / \u00a0/ rw - ext4 /dev/sda1 rw\n" } });
    expect(new LinuxReader(fs, paths).read("boot-disk-serial")).toEqual([{ ok: false, reason: "missing" }]);
  });

  it("judges the dev file and addr_assign_type by ASCII whitespace only", () => {
    const withNbsp = memoryFs({
      files: { "/proc/self/mountinfo": MOUNTINFO, "/disk/dev": "8:0\u00a0\n" },
      real: { "/sys/dev/block/8:1": "/disk" },
    });
    expect(new LinuxReader(withNbsp, paths).read("boot-disk-serial")).toEqual([{ ok: false, reason: "missing" }]);
    const nic = memoryFs({
      dirs: { "/sys/class/net": ["eth0"] },
      files: { "/sys/class/net/eth0/addr_assign_type": "0\u00a0\n", "/sys/class/net/eth0/address": "aa:bb:cc:dd:ee:ff\n" },
      links: { "/sys/class/net/eth0/device": "../x", "/sys/class/net/eth0/device/subsystem": "../../bus/pci" },
    });
    expect(new LinuxReader(nic, paths).read("permanent-mac")).toEqual([{ ok: false, reason: "missing", absent: true }]);
  });

  it("ignores a root line whose device number is malformed", () => {
    const fs = memoryFs({ files: { "/proc/self/mountinfo": "28 1 x:y / / rw - ext4 /dev/root rw\n" } });
    expect(new LinuxReader(fs, paths).read("boot-disk-serial")).toEqual([{ ok: false, reason: "missing" }]);
  });

  it("reports a refused block node", () => {
    const fs = memoryFs({
      files: { "/proc/self/mountinfo": MOUNTINFO },
      fail: { "/sys/dev/block/8:1": "EIO" },
    });
    expect(new LinuxReader(fs, paths).read("boot-disk-serial")).toEqual([
      { ok: false, reason: "io-error", osCode: "EIO" },
    ]);
  });

  const stacked = (extra: Parameters<typeof memoryFs>[0]) =>
    memoryFs({
      files: { "/proc/self/mountinfo": MOUNTINFO, ...extra?.files },
      dirs: { "/d/slaves": ["sda"], "/d/dm": [], ...extra?.dirs },
      real: { "/sys/dev/block/8:1": "/d", ...extra?.real },
      fail: extra?.fail ?? {},
    });

  it("takes a plain file named dm or md for no marker: the markers are subdirectories", () => {
    // /disk carries plain FILES named dm and md, and a slaves/ entry that leads to another
    // device with a different serial. Wrongly treated as stacked, the reader would follow the
    // slave and answer WRONG; read as the physical disk it answers RIGHT.
    const fs = memoryFs({
      files: {
        "/proc/self/mountinfo": MOUNTINFO,
        "/disk/dm": "",
        "/disk/md": "",
        "/disk/dev": "8:0\n",
        "/run/udev/data/b8:0": "E:ID_SERIAL_SHORT=RIGHT\n",
        "/other/dev": "9:9\n",
        "/run/udev/data/b9:9": "E:ID_SERIAL_SHORT=WRONG\n",
      },
      dirs: { "/disk/slaves": ["sdb"] },
      real: { "/sys/dev/block/8:1": "/disk", "/disk/slaves/sdb": "/other" },
    });
    const [udev] = new LinuxReader(fs, paths).read("boot-disk-serial");
    expect(udev).toEqual({ ok: true, raw: { kind: "udev", text: "E:ID_SERIAL_SHORT=RIGHT\n" } });
  });

  it("does follow the slaves of a device whose dm marker is a directory", () => {
    const fs = memoryFs({
      files: {
        "/proc/self/mountinfo": MOUNTINFO,
        "/disk/dev": "8:0\n",
        "/run/udev/data/b8:0": "E:ID_SERIAL_SHORT=WRONG\n",
        "/other/dev": "9:9\n",
        "/run/udev/data/b9:9": "E:ID_SERIAL_SHORT=RIGHT\n",
      },
      dirs: { "/disk/dm": [], "/disk/slaves": ["sdb"] },
      real: { "/sys/dev/block/8:1": "/disk", "/disk/slaves/sdb": "/other" },
    });
    const [udev] = new LinuxReader(fs, paths).read("boot-disk-serial");
    expect(udev).toEqual({ ok: true, raw: { kind: "udev", text: "E:ID_SERIAL_SHORT=RIGHT\n" } });
  });

  it("reports a refused slaves directory of a stacked device", () => {
    const fs = stacked({ fail: { "/d/slaves": "EACCES" } });
    expect(new LinuxReader(fs, paths).read("boot-disk-serial")).toEqual([
      { ok: false, reason: "permission-denied" },
    ]);
  });

  it("reports a slave that cannot be resolved", () => {
    const fs = stacked({ fail: { "/d/slaves/sda": "EIO" } });
    expect(new LinuxReader(fs, paths).read("boot-disk-serial")).toEqual([
      { ok: false, reason: "io-error", osCode: "EIO" },
    ]);
  });

  it("reports an unreadable or malformed dev file of the physical disk", () => {
    const base = { files: { "/proc/self/mountinfo": MOUNTINFO }, real: { "/sys/dev/block/8:1": "/disk" } };
    expect(
      new LinuxReader(memoryFs({ ...base, fail: { "/disk/dev": "EACCES" } }), paths).read("boot-disk-serial"),
    ).toEqual([{ ok: false, reason: "permission-denied" }]);
    expect(
      new LinuxReader(memoryFs({ files: { ...base.files, "/disk/dev": "not-a-number\n" }, real: base.real }), paths).read(
        "boot-disk-serial",
      ),
    ).toEqual([{ ok: false, reason: "missing" }]);
  });

  it("reads the udev file and, for an nvme<N>n<M> disk, the controller's serial file", () => {
    const fs = memoryFs({
      files: {
        "/proc/self/mountinfo": MOUNTINFO,
        "/x/nvme0n1/dev": "259:0\n",
        "/run/udev/data/b259:0": "E:ID_MODEL=X\n",
        "/sys/class/nvme/nvme0/serial": "NV123\n",
      },
      real: { "/sys/dev/block/8:1": "/x/nvme0n1" },
    });
    const outcomes = new LinuxReader(fs, paths).read("boot-disk-serial");
    expect(outcomes.map((o) => (o.ok ? o.raw.kind : o.reason))).toEqual(["udev", "text"]);
  });
});

describe("permanent-mac failures", () => {
  it("reports an unreadable interface listing", () => {
    const fs = memoryFs({ fail: { "/sys/class/net": "EACCES" } });
    expect(new LinuxReader(fs, paths).read("permanent-mac")).toEqual([
      { ok: false, reason: "permission-denied" },
    ]);
  });

  it("skips an interface whose address file cannot be read, never reporting an error for it", () => {
    const fs = memoryFs({
      dirs: { "/sys/class/net": ["eth0"] },
      files: { "/sys/class/net/eth0/addr_assign_type": "0\n" },
      links: {
        "/sys/class/net/eth0/device": "../x",
        "/sys/class/net/eth0/device/subsystem": "../../bus/pci",
      },
      fail: { "/sys/class/net/eth0/address": "EACCES" },
    });
    expect(new LinuxReader(fs, paths).read("permanent-mac")).toEqual([
      { ok: false, reason: "missing", absent: true },
    ]);
  });

  it("requires the device link and its subsystem link to be symlinks", () => {
    const base = {
      dirs: { "/sys/class/net": ["eth0"] },
      files: { "/sys/class/net/eth0/addr_assign_type": "0\n", "/sys/class/net/eth0/address": "aa:bb:cc:dd:ee:ff\n" },
    };
    const noDevice = memoryFs(base);
    const noSubsystem = memoryFs({ ...base, links: { "/sys/class/net/eth0/device": "../x" } });
    const usb = memoryFs({
      ...base,
      links: { "/sys/class/net/eth0/device": "../x", "/sys/class/net/eth0/device/subsystem": "../../bus/usb" },
    });
    for (const fs of [noDevice, noSubsystem, usb]) {
      expect(new LinuxReader(fs, paths).read("permanent-mac")).toEqual([
        { ok: false, reason: "missing", absent: true },
      ]);
    }
  });
});
