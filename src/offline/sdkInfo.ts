import { version } from "../../package.json";

/**
 * `"<name>/<version>"` as the request's `sdk` member: the telemetry-grade
 * hint the console shows next to the seat. It is never trusted for a decision.
 */
export const OFFLINE_SDK_ID = `tamga-js/${version}`;
