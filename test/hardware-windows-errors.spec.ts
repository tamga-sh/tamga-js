/**
 * Failure and bound paths of the Windows reader: refused handles, driver
 * answers that do not add up, registry oddities. Run against the fake in
 * `helpers/fakeWin32.ts`.
 */

import { describe, expect, it } from "vitest";

import type { KoffiModule } from "../src/hardware/koffi.js";
import { WindowsReader } from "../src/hardware/windows.js";
import { writeOut } from "./helpers/fakeKoffi.js";
import { buildKoffi, ERROR_ACCESS_DENIED, ERROR_MORE_DATA, newState, rawSmbios } from "./helpers/fakeWin32.js";
import type { Win32State } from "./helpers/fakeWin32.js";

/** The same fake with one native function replaced. */
function override(
  koffi: KoffiModule,
  name: string,
  impl: (original: (...args: unknown[]) => unknown, ...args: unknown[]) => unknown,
): KoffiModule {
  return {
    ...koffi,
    load: (path) => {
      const lib = koffi.load(path);
      return {
        func: (proto) => {
          const original = lib.func(proto);
          return new RegExp(`\\b${name}\\(`).test(proto)
            ? (...args: unknown[]) => impl(original, ...args)
            : original;
        },
      };
    },
  };
}

const read = (koffi: KoffiModule, source: Parameters<WindowsReader["read"]>[0]) =>
  new WindowsReader(koffi).read(source);

describe("SMBIOS firmware table", () => {
  it("retries when the table grows between the size call and the data call", () => {
    const state = newState();
    state.firmware = rawSmbios(3, 0, Buffer.from([1, 2, 3]));
    let calls = 0;
    const koffi = override(buildKoffi(state), "GetSystemFirmwareTable", (original, ...args) => {
      // The data call (a real buffer) reports a larger table once, which asks for a retry.
      if (args[2] !== null && calls++ === 0) return (state.firmware as Buffer).length + 10;
      return original(...args);
    });
    const [outcome] = read(koffi, "smbios-system-uuid");
    expect(outcome?.ok).toBe(true);
  });

  it("gives up with io-error rather than looping when the table keeps growing", () => {
    const state = newState();
    state.firmware = rawSmbios(3, 0, Buffer.from([1]));
    const koffi = override(buildKoffi(state), "GetSystemFirmwareTable", (original, ...args) =>
      args[2] === null ? original(...args) : (state.firmware as Buffer).length + 1,
    );
    expect(read(koffi, "smbios-system-uuid")).toEqual([{ ok: false, reason: "io-error", osCode: ERROR_MORE_DATA }]);
  });

  it("refuses an absurd size from the firmware call", () => {
    const koffi = override(buildKoffi(newState()), "GetSystemFirmwareTable", () => 0x7fffffff);
    expect(read(koffi, "smbios-system-uuid")).toEqual([{ ok: false, reason: "missing" }]);
  });

  it("reports a failure on the data call", () => {
    const state = newState();
    state.firmware = rawSmbios(3, 0, Buffer.from([1]));
    const koffi = override(buildKoffi(state), "GetSystemFirmwareTable", (original, ...args) => {
      if (args[2] === null) return original(...args);
      state.lastError = ERROR_ACCESS_DENIED;
      return 0;
    });
    expect(read(koffi, "smbios-system-uuid")).toEqual([{ ok: false, reason: "permission-denied" }]);
  });
});

describe("boot disk", () => {
  it("reports missing when the system drive cannot be determined", () => {
    const koffi = override(buildKoffi(newState()), "GetSystemWindowsDirectoryW", () => 0);
    expect(read(koffi, "boot-disk-serial")).toEqual([{ ok: false, reason: "missing" }]);
  });

  it("reports missing for a Windows directory that does not start with a drive letter", () => {
    const koffi = override(buildKoffi(newState()), "GetSystemWindowsDirectoryW", (_original, buffer) => {
      writeOut(buffer, Buffer.from("\\\\server\\share", "utf16le"));
      return 14;
    });
    expect(read(koffi, "boot-disk-serial")).toEqual([{ ok: false, reason: "missing" }]);
  });

  it("maps a refused volume handle", () => {
    const state = newState();
    state.openErrors.set("\\\\.\\C:", ERROR_ACCESS_DENIED);
    expect(read(buildKoffi(state), "boot-disk-serial")).toEqual([{ ok: false, reason: "permission-denied" }]);
  });

  it("reports an io-error with the code for an unexpected volume ioctl failure", () => {
    const state = newState();
    const koffi = override(buildKoffi(state), "DeviceIoControl", (original, ...args) => {
      if (args[1] === 0x560000) {
        state.lastError = 1117;
        return 0;
      }
      return original(...args);
    });
    expect(read(koffi, "boot-disk-serial")).toEqual([{ ok: false, reason: "io-error", osCode: 1117 }]);
  });

  it("gives up with io-error when the volume keeps answering ERROR_MORE_DATA", () => {
    const state = newState();
    const koffi = override(buildKoffi(state), "DeviceIoControl", (original, ...args) => {
      if (args[1] === 0x560000) {
        state.lastError = ERROR_MORE_DATA;
        return 0;
      }
      return original(...args);
    });
    expect(read(koffi, "boot-disk-serial")).toEqual([{ ok: false, reason: "io-error", osCode: ERROR_MORE_DATA }]);
  });

  it("reports missing for a volume answer shorter than its header", () => {
    const koffi = override(buildKoffi(newState()), "DeviceIoControl", (original, ...args) => {
      if (args[1] !== 0x560000) return original(...args);
      (args[6] as number[])[0] = 4;
      return 1;
    });
    expect(read(koffi, "boot-disk-serial")).toEqual([{ ok: false, reason: "missing" }]);
  });

  it("reports an io-error for an unexpected physical-drive ioctl failure", () => {
    const state = newState();
    const koffi = override(buildKoffi(state), "DeviceIoControl", (original, ...args) => {
      if (args[1] === 0x2d1400) {
        state.lastError = 31;
        return 0;
      }
      return original(...args);
    });
    expect(read(koffi, "boot-disk-serial")).toEqual([{ ok: false, reason: "io-error", osCode: 31 }]);
  });

  it("grows its descriptor buffer when the driver reports a larger descriptor", () => {
    const state = newState();
    state.serials = new Map([[0, "S".repeat(2000)]]);
    const [outcome] = read(buildKoffi(state), "boot-disk-serial");
    expect(outcome?.ok && outcome.raw.kind === "bytes" ? outcome.raw.bytes.length : -1).toBe(2000);
  });

  it("gives up with io-error when the descriptor never fits", () => {
    const state = newState();
    const koffi = override(buildKoffi(state), "DeviceIoControl", (original, ...args) => {
      if (args[1] === 0x2d1400) {
        state.lastError = ERROR_MORE_DATA;
        return 0;
      }
      return original(...args);
    });
    expect(read(koffi, "boot-disk-serial")).toEqual([{ ok: false, reason: "io-error", osCode: ERROR_MORE_DATA }]);
  });

  it("reports missing for a descriptor answer shorter than its Size field", () => {
    const koffi = override(buildKoffi(newState()), "DeviceIoControl", (original, ...args) => {
      if (args[1] !== 0x2d1400) return original(...args);
      (args[6] as number[])[0] = 6;
      return 1;
    });
    expect(read(koffi, "boot-disk-serial")).toEqual([{ ok: false, reason: "missing" }]);
  });
});

describe("adapters", () => {
  const adapters = (state: Win32State): void => {
    state.adapters = [{ name: "{A}", type: 6, mac: [2, 0, 0, 0, 0, 1] }];
  };

  it("maps a refused adapter query", () => {
    const koffi = override(buildKoffi(newState()), "GetAdaptersAddresses", () => ERROR_ACCESS_DENIED);
    expect(read(koffi, "permanent-mac")).toEqual([{ ok: false, reason: "permission-denied" }]);
  });

  it("reports an io-error with the code for any other adapter query failure", () => {
    const koffi = override(buildKoffi(newState()), "GetAdaptersAddresses", () => 87);
    expect(read(koffi, "permanent-mac")).toEqual([{ ok: false, reason: "io-error", osCode: 87 }]);
  });

  it("reports missing for an absurd required size", () => {
    const koffi = override(buildKoffi(newState()), "GetAdaptersAddresses", (_original, ...args) => {
      (args[4] as number[])[0] = 0x7fffffff;
      return 111;
    });
    expect(read(koffi, "permanent-mac")).toEqual([{ ok: false, reason: "missing" }]);
  });

  it("retries when the adapter list grows, and gives up after a few attempts", () => {
    const state = newState();
    adapters(state);
    let calls = 0;
    const koffi = override(buildKoffi(state), "GetAdaptersAddresses", (original, ...args) => {
      calls++;
      if (calls <= 2) {
        (args[4] as number[])[0] = 2000;
        return 111;
      }
      return original(...args);
    });
    expect(read(koffi, "permanent-mac")[0]?.ok).toBe(true);

    const stubborn = override(buildKoffi(state), "GetAdaptersAddresses", (_original, ...args) => {
      (args[4] as number[])[0] = 2000;
      return 111;
    });
    expect(read(stubborn, "permanent-mac")).toEqual([{ ok: false, reason: "io-error", osCode: 111 }]);
  });

  it("skips an adapter entry that has no name or an oversized address length", () => {
    const state = newState();
    state.adapters = [
      { name: "{A}", type: 6, mac: [2, 0, 0, 0, 0, 1], length: 200 },
      { name: "{B}", type: 6, mac: [2, 0, 0, 0, 0, 2] },
    ];
    const outcomes = read(buildKoffi(state), "permanent-mac");
    expect(outcomes).toHaveLength(1);
  });
});

describe("registry", () => {
  const guid = (state: Win32State): void => {
    state.guid = "11111111-2222-3333-4444-555555555555";
  };

  it("reports missing for a value that is not a string", () => {
    const state = newState();
    guid(state);
    const koffi = override(buildKoffi(state), "RegQueryValueExW", (original, ...args) => {
      const status = original(...args);
      (args[3] as number[])[0] = 4;
      return status;
    });
    expect(read(koffi, "os-machine-id")).toEqual([{ ok: false, reason: "missing" }]);
  });

  it("reports missing for an empty or oversized value", () => {
    const state = newState();
    guid(state);
    for (const size of [0, 100_000]) {
      const koffi = override(buildKoffi(state), "RegQueryValueExW", (original, ...args) => {
        const status = original(...args);
        if (args[4] === null) (args[5] as number[])[0] = size;
        return status;
      });
      expect(read(koffi, "os-machine-id")).toEqual([{ ok: false, reason: "missing" }]);
    }
  });

  it("maps a failure on the data read", () => {
    const state = newState();
    guid(state);
    const koffi = override(buildKoffi(state), "RegQueryValueExW", (original, ...args) =>
      args[4] === null ? original(...args) : ERROR_ACCESS_DENIED,
    );
    expect(read(koffi, "os-machine-id")).toEqual([{ ok: false, reason: "permission-denied" }]);
  });

  it("keeps a NUL inside the value, so it is unusable rather than cut short", () => {
    const state = newState();
    state.guid = "1111\0" + "2222";
    const [outcome] = read(buildKoffi(state), "os-machine-id");
    expect(outcome?.ok && outcome.raw.kind === "text" ? outcome.raw.text : "").toBe("1111\0" + "2222");
  });

  it("drops only the one terminator, not every trailing NUL", () => {
    const state = newState();
    state.guid = "abcd\0";
    const [outcome] = read(buildKoffi(state), "os-machine-id");
    expect(outcome?.ok && outcome.raw.kind === "text" ? outcome.raw.text : "").toBe("abcd\0");
  });

  it("closes the key on every path", () => {
    const state = newState();
    guid(state);
    let closed = 0;
    const koffi = override(buildKoffi(state), "RegCloseKey", () => {
      closed++;
      return 0;
    });
    read(koffi, "os-machine-id");
    expect(closed).toBe(1);
  });
});

describe("library loading", () => {
  const loadedPaths = (state: Win32State): string[] => {
    const loaded: string[] = [];
    const base = buildKoffi(state);
    const koffi: KoffiModule = {
      ...base,
      load: (path) => {
        loaded.push(path);
        return base.load(path);
      },
    };
    read(koffi, "os-machine-id");
    return loaded;
  };

  it("loads kernel32 by bare name (a KnownDLL) and every other system DLL from the directory the OS reports", () => {
    const state = newState();
    state.systemDirectory = "D:\\Sys\\System32";
    expect(loadedPaths(state)).toEqual(["kernel32.dll", "D:\\Sys\\System32\\iphlpapi.dll", "D:\\Sys\\System32\\advapi32.dll"]);
  });

  it("never reads the environment to decide where to load from", () => {
    const before = process.env["SystemRoot"];
    process.env["SystemRoot"] = "Z:\\attacker";
    try {
      expect(loadedPaths(newState()).join("|")).not.toContain("attacker");
    } finally {
      if (before === undefined) delete process.env["SystemRoot"];
      else process.env["SystemRoot"] = before;
    }
  });

  it("reports an io-error rather than guessing a path when the system directory cannot be determined", () => {
    const state = newState();
    state.systemDirectory = "";
    expect(read(buildKoffi(state), "os-machine-id")).toEqual([
      { ok: false, reason: "io-error", osCode: "koffi" },
    ]);
  });
});
