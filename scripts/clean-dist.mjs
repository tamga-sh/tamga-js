#!/usr/bin/env node
// `tsup` builds the Node and browser bundles as two parallel configs, so neither
// can own `clean` without racing the other's output. The build cleans here, once.
import { rmSync } from "node:fs";

rmSync(new URL("../dist", import.meta.url), { recursive: true, force: true });
