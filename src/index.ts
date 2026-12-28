/**
 * `@tamga/sdk` — public entrypoint.
 *
 * Official JavaScript/TypeScript SDK for Tamga: license activation, offline
 * verification, and machine management. Documentation: https://tamga.sh
 *
 * Everything re-exported below is the supported surface. Three groups:
 *
 * - {@link TamgaClient} and its models — every networked operation.
 * - `verifyAndDecryptLicenseFile` / `verifyAndDecryptMachineFile` /
 *   `verifyOfflineProof` — offline verification, no network access needed once
 *   the relevant public key is embedded in the calling application.
 * - The `TamgaError` hierarchy — match on the stable `.code`/`.kind`, never on
 *   `.message`.
 *
 * ⚠️ **Auth is enforced server-side, and a license key is not automatically a
 * valid credential.** `Authorization: License <key>` is accepted only when the
 * license's policy sets `authentication_strategy` to `"LICENSE"` or `"MIXED"`;
 * the column defaults to `"TOKEN"`, under which every call returns
 * `401 LICENSE_NOT_ALLOWED` — a configuration precondition, not something a
 * retry or a different key can fix.
 */

export {
  TamgaClient,
  MAX_PAGE_SIZE,
  ARTIFACT_TTL_MIN_SECONDS,
  ARTIFACT_TTL_MAX_SECONDS,
} from "./client.js";
export type {
  TamgaClientConfig,
  CreateMachineOptions,
  ListOptions,
  ListMachinesOptions,
  MachineSortField,
  SortOrder,
  UpdateMachineOptions,
  UpgradeCheckOptions,
  ArtifactDownloadOptions,
  ListReleasesOptions,
  DownloadArtifactOptions,
  HeartbeatOptions,
} from "./client.js";
export type { ArtifactDestination, DownloadedArtifact } from "./artifactDownload.js";
export {
  InstallationIdentity,
  InstallationFingerprint,
  installationFingerprint,
  INSTALLATION_SCHEME,
  INSTALLATION_SOURCE,
} from "./installation.js";
export type { InstallationStorage, HeartbeatSequence, SequenceStatus } from "./installation.js";

export type {
  AuthCredentials,
  BasicAuthForm,
  TransportConfig,
  ResponseInfo,
  RateLimitInfo,
} from "./transport.js";
export { sanitizeVersion, DEFAULT_API_VERSION, DEFAULT_TIMEOUT_MS } from "./transport.js";

export type {
  ValidationCode,
  LicenseValidationResult,
  ValidationResult,
} from "./models/validation.js";
export type { License, LicenseAttributes, LicenseScope, Entitlement, EntitlementAttributes } from "./models/license.js";
export type {
  Machine,
  MachineAttributes,
  Component,
  ComponentAttributes,
  Process,
  ProcessAttributes,
  HeartbeatStatus,
  FingerprintStrength,
} from "./models/machine.js";
export {
  fingerprintStrengthOf,
  toPidString,
  heartbeatWindowMsFromMachine,
  MACHINE_HEARTBEAT_WINDOW_MS,
  MACHINE_HEARTBEAT_INTERVAL_DIVISOR,
  PROCESS_HEARTBEAT_WINDOW_MS,
} from "./models/machine.js";
export type { OffsetPage, OffsetPageMeta } from "./models/page.js";
export type { Release, ReleaseAttributes } from "./models/release.js";
export type {
  Artifact,
  ArtifactAttributes,
  ArtifactDownloadUrl,
} from "./models/artifact.js";
export type { HealthStatus } from "./models/health.js";
export type {
  Policy,
  PolicyAttributes,
  LicenseScheme,
  OverageStrategy,
  HeartbeatCullStrategy,
  HeartbeatResurrectionStrategy,
  CheckInInterval,
} from "./models/policy.js";
export {
  overageStrategyAllows,
  resolveOverageStrategy,
  resolveHeartbeatResurrectionStrategy,
  effectiveHeartbeatWindowMs,
  ExpirationStrategy,
  RenewalBasis,
  AuthenticationStrategy,
} from "./models/policy.js";

export {
  TamgaError,
  TamgaNetworkError,
  TamgaParseError,
  TamgaApiErrorException,
  ApiError,
  NotFoundError,
  UnauthorizedError,
  ForbiddenError,
  InternalServerErrorException,
  KeyTakenError,
  FingerprintTakenError,
  PidTakenError,
  CheckInNotRequiredError,
  TtlInvalidError,
  LicenseNotEncryptedError,
  EncryptionRequiredError,
  LicenseKeyMissingError,
  SchemeNotSupportedError,
  DatasetInvalidError,
  MachineLimitExceededError,
  CoreLimitExceededError,
  MemoryLimitExceededError,
  DiskLimitExceededError,
  MeterLimitExceededError,
  TooManyProcessesError,
  LicenseSuspendedError,
  LicenseExpiredError,
  LicenseNotAllowedError,
  SigningKeyMissingError,
  SecretKeyMissingError,
  CheckoutError,
  SigningKeyError,
  ProofError,
  ResponseSignatureError,
  ActivationRollbackError,
  FingerprintError,
  ArtifactIntegrityError,
  InstallationIdentityError,
  parseApiErrors,
  errorFromApiError,
  apiErrorFromResponseBody,
} from "./errors.js";
export type {
  ArtifactIntegrityKind,
  CheckoutErrorKind,
  CheckoutErrorCode,
  ProofErrorKind,
  ProofErrorCode,
  TamgaApiError,
  JsonApiErrorObject,
  JsonApiErrorSource,
} from "./errors.js";

export {
  parseLicenseFile,
  verifyAndDecryptLicenseFile,
  verifyLicenseFileWithClaims,
  verifyLicenseFileWithKeySet,
} from "./checkout/licenseFile.js";
export type {
  LicenseFileAlgorithm,
  ParsedLicenseFile,
  LicenseFile,
  LicenseFileResource,
  LicenseFileClaims,
  VerifiedLicenseFile,
} from "./checkout/licenseFile.js";

export {
  parseMachineFile,
  verifyAndDecryptMachineFile,
  verifyMachineFileWithClaims,
  verifyMachineFileWithKeySet,
  checkTtl,
  MAX_TTL_SECS,
} from "./checkout/machineFile.js";
export type {
  MachineKeyMaterial,
  ParsedMachineFile,
  MachineFile,
  MachineFileResource,
  MachineFileClaims,
  VerifiedMachineFile,
} from "./checkout/machineFile.js";

export { verifyLicenseAndMachine } from "./checkout/pair.js";
export type { VerifiedLicenseAndMachine } from "./checkout/pair.js";
export type { LicenseVerifyOptions, MachineVerifyOptions } from "./checkout/claims.js";
export { verifyOfflineProofV3, PROOF_V3_PREFIX } from "./proof.js";
export type { OfflineProofV3Expectations, VerifiedProofV3, ProofV3Payload } from "./proof.js";

export {
  computeFingerprint,
  canonicalFingerprintString,
  FINGERPRINT_DOMAIN,
} from "./fingerprint.js";
export type { FingerprintComponent } from "./fingerprint.js";

export { SigningKeySet, isWellFormedKeyId } from "./checkout/keySet.js";
export type { SigningKeyIdMismatch } from "./checkout/keySet.js";
export type { SigningKey, SigningKeyAttributes } from "./models/signingKey.js";

export { signingKeyId, SIGNING_KEY_ID_LENGTH } from "./crypto/keyId.js";
export {
  verifyMlDsa87,
  isMlDsa87Spki,
  mlDsa87Implementation,
  SIGNING_CONTEXTS,
  ML_DSA_87_SIGNATURE_LENGTH,
  ML_DSA_87_SPKI_LENGTH,
} from "./crypto/mlDsa.js";
export type { SigningContext } from "./crypto/mlDsa.js";
export { deriveHkdfKey } from "./crypto/hkdf.js";
export { deriveLicenseFileKey } from "./crypto/hkdf.js";
export { decryptAesGcm, encryptAesGcm } from "./crypto/aesGcm.js";

export {
  detectFingerprint,
  detectFingerprintSync,
  HardwareFingerprint,
  HARDWARE_SCHEME,
  HARDWARE_SOURCES,
  isHardwareFingerprint,
  InvalidNamespaceError,
  NoUsableSourceError,
  FingerprintUsageError,
} from "./hardware/index.js";
export type {
  DetectFingerprintOptions,
  FingerprintMetadata,
  FingerprintUsageErrorKind,
  HardwareSource,
  HardwareStrength,
  SourceAttempt,
  UnavailableReason,
} from "./hardware/index.js";
