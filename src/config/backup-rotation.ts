// Config publication stages candidates before consuming recovery history.
import { randomUUID } from "node:crypto";
import type fs from "node:fs";
import path from "node:path";
import { tempFile } from "@openclaw/fs-safe/advanced";
import { replaceFileAtomicSync, type ReplaceFileAtomicSyncOptions } from "@openclaw/fs-safe/atomic";
import { isRootFileMissingFailure, openRootFileSync } from "../infra/boundary-file-read.js";
import { ConfigMutationConflictError } from "./mutation-conflict.js";
import { createConfigWriteAuthorityGuard } from "./write-authority.js";

export const CONFIG_BACKUP_COUNT = 5;

export const REQUIRED_CONFIG_BACKUP_CAPABILITIES = Object.freeze({ requireDurableBackup: 1 });

/** Prepare backup bytes without blocking unrelated Gateway requests. */
export async function prepareConfigFileWrite(
  params: {
    configPath: string;
    content: string;
    previousRaw: string | null;
    warn?: (message: string) => void;
    fsModule: typeof fs;
    assertCurrent?: () => void;
    destinationHardlinks?: "reject";
    durable?: boolean;
    requireBackup?: boolean;
  } & Pick<ReplaceFileAtomicSyncOptions, "assertBeforeMutation" | "onDestinationState" | "dirMode">,
) {
  const { configPath, fsModule, requireBackup } = params;
  const durable = requireBackup || params.durable;
  const assertCurrent = createConfigWriteAuthorityGuard(params.assertCurrent);
  const assertBeforeMutation = createConfigWriteAuthorityGuard(
    params.assertBeforeMutation ?? assertCurrent,
  );
  const rethrowRequiredBackupConflict = (...errors: unknown[]) => {
    const conflict =
      requireBackup && errors.find((error) => error instanceof ConfigMutationConflictError);
    if (conflict) {
      throw conflict;
    }
  };
  // Keep the primary failure as the cause while retaining both errors in order.
  const backupError = (message: string, first: unknown, second: unknown, cause: unknown) =>
    new AggregateError([first, second], message, { cause });
  let backupRotationWarningIssued = false;
  const warnBackupRotationFailure = () => {
    if (backupRotationWarningIssued) {
      return;
    }
    backupRotationWarningIssued = true;
    try {
      params.warn?.(
        "Config backup rotation failed; the config write is continuing without a guaranteed current backup. Before making further config changes, create and verify a backup with `openclaw backup create --verify`.",
      );
    } catch {
      // Logging must not turn best-effort backup maintenance into a failed config write.
    }
  };
  assertCurrent?.();
  // Refuse invalid source bytes before staging them as recovery history.
  assertBeforeMutation();
  if (requireBackup && params.previousRaw === null) {
    throw new Error("Required config backup has no existing source");
  }
  let backup: Awaited<ReturnType<typeof tempFile>> | undefined;
  try {
    if (params.previousRaw !== null) {
      backup = await tempFile({
        rootDir: path.dirname(configPath),
        prefix: "openclaw-config-backup",
        fileName: "original",
      });
      assertCurrent?.();
      await using handle = await fsModule.promises.open(backup.path, "wx", 0o600);
      assertCurrent?.();
      await handle.writeFile(params.previousRaw, "utf8");
      assertCurrent?.();
      if (durable) {
        await handle.sync();
        assertCurrent?.();
      }
    }
  } catch (error) {
    try {
      await backup?.[Symbol.asyncDispose]();
    } catch (cleanupError) {
      rethrowRequiredBackupConflict(error, cleanupError);
      throw backupError(
        "Config backup preparation and cleanup failed",
        error,
        cleanupError,
        requireBackup ? error : cleanupError,
      );
    }
    backup = undefined;
    if (requireBackup) {
      throw error;
    }
    // Backup creation remains best effort; failed preparation never consumes history.
    assertCurrent?.();
    warnBackupRotationFailure();
  }
  return {
    publish() {
      const publication = {
        filePath: configPath,
        content: params.content,
        allowDrvfsRenameRecovery: true,
        dirMode: params.dirMode ?? 0o700,
        mode: 0o600,
        copyFallbackOnPermissionError: true,
        destinationHardlinks: params.destinationHardlinks,
        syncTempFile: durable,
        syncParentDir: durable,
        fileSystem: fsModule,
        throwOnCleanupError: true,
        assertBeforeMutation,
        onDestinationState: params.onDestinationState,
        beforeRename: () => {
          if (!backup) {
            return;
          }
          const openBackupArtifact = (absolutePath: string) => {
            const opened = openRootFileSync({
              absolutePath,
              rootPath: path.dirname(configPath),
              boundaryLabel: "config backup directory",
              ioFs: fsModule,
            });
            return {
              ...opened,
              [Symbol.dispose]() {
                if (opened.ok) {
                  fsModule.closeSync(opened.fd);
                }
              },
            };
          };
          const captureBackupIdentity = (
            filePath: string,
            fd: number | undefined,
            role: "source" | "destination",
          ) => {
            const captured =
              fd === undefined ? undefined : fsModule.fstatSync(fd, { bigint: true });
            return () => {
              const current = fsModule.lstatSync(filePath, {
                bigint: true,
                throwIfNoEntry: role === "source",
              });
              const held = fd === undefined ? undefined : fsModule.fstatSync(fd, { bigint: true });
              if (
                captured
                  ? [current, held].some(
                      (entry) =>
                        !entry ||
                        !entry.isFile() ||
                        entry.nlink !== 1n ||
                        entry.dev !== captured.dev ||
                        entry.ino !== captured.ino,
                    )
                  : current
              ) {
                throw new ConfigMutationConflictError(`config backup ${role} changed`, {
                  retryable: false,
                });
              }
            };
          };
          const mutateBackupArtifact = (from: string, to?: string, mustExist = false) => {
            assertBeforeMutation();
            try {
              using destination = to ? openBackupArtifact(to) : undefined;
              if (destination && !destination.ok && !isRootFileMissingFailure(destination)) {
                if (requireBackup) {
                  throw new Error("Required config backup destination is unavailable");
                }
                warnBackupRotationFailure();
                return;
              }
              using source = openBackupArtifact(from);
              if (!source.ok) {
                const missing = isRootFileMissingFailure(source);
                if (requireBackup && (mustExist || !missing)) {
                  throw new Error("Required config backup source is unavailable");
                }
                if (!missing) {
                  warnBackupRotationFailure();
                }
                return;
              }
              const assertSource = captureBackupIdentity(source.path, source.fd, "source");
              const assertDestination = to
                ? captureBackupIdentity(
                    to,
                    destination?.ok ? destination.fd : undefined,
                    "destination",
                  )
                : undefined;
              const assertBackupCurrent = () => {
                assertBeforeMutation();
                assertSource();
                assertDestination?.();
              };
              assertBackupCurrent();
              if (to) {
                fsModule.fchmodSync(source.fd, 0o600);
                assertBackupCurrent();
                fsModule.renameSync(source.path, to);
              } else {
                fsModule.unlinkSync(source.path);
              }
            } catch (error) {
              try {
                assertBeforeMutation();
              } catch (authorityError) {
                if (!requireBackup || authorityError === error) {
                  throw authorityError;
                }
                rethrowRequiredBackupConflict(authorityError, error);
                throw backupError(
                  "Config backup mutation and authority check failed",
                  error,
                  authorityError,
                  error,
                );
              }
              if (requireBackup || error instanceof ConfigMutationConflictError) {
                throw error;
              }
              warnBackupRotationFailure();
            }
          };
          const base = `${configPath}.bak`;
          mutateBackupArtifact(`${base}.${CONFIG_BACKUP_COUNT - 1}`);
          for (let index = CONFIG_BACKUP_COUNT - 2; index >= 0; index--) {
            const from = index === 0 ? base : `${base}.${index}`;
            mutateBackupArtifact(from, `${base}.${index + 1}`);
          }
          mutateBackupArtifact(backup.path, base, true);
          if (requireBackup) {
            // Retain and sync the recovery name before publishing new config bytes.
            const directoryFd = fsModule.openSync(path.dirname(configPath), "r");
            let primaryFailure: { error: unknown } | undefined;
            let closeFailure: { error: unknown } | undefined;
            try {
              assertBeforeMutation();
              fsModule.fsyncSync(directoryFd);
              assertBeforeMutation();
            } catch (error) {
              primaryFailure = { error };
            } finally {
              try {
                fsModule.closeSync(directoryFd);
              } catch (error) {
                closeFailure = { error };
              }
            }
            if (primaryFailure && closeFailure) {
              rethrowRequiredBackupConflict(primaryFailure.error, closeFailure.error);
              throw new AggregateError(
                [primaryFailure.error, closeFailure.error],
                "Config backup sync and close failed",
                { cause: primaryFailure.error },
              );
            }
            if (primaryFailure) {
              throw primaryFailure.error;
            }
            if (closeFailure) {
              throw closeFailure.error;
            }
          }
        },
      } satisfies ReplaceFileAtomicSyncOptions;
      if (!requireBackup) {
        return replaceFileAtomicSync(publication);
      }
      // Cleanup of the atomic writer's temp file can wrap a pre-publication conflict.
      let backupConflict: ConfigMutationConflictError | undefined;
      try {
        return replaceFileAtomicSync({
          ...publication,
          beforeRename() {
            try {
              publication.beforeRename();
            } catch (error) {
              if (error instanceof ConfigMutationConflictError) {
                backupConflict = error;
              }
              throw error;
            }
          },
        });
      } catch (error) {
        throw backupConflict ?? error;
      }
    },
    async [Symbol.asyncDispose]() {
      await backup?.[Symbol.asyncDispose]();
    },
  };
}

interface PreUpdateSnapshotFs {
  writeFile: (
    path: string,
    content: string,
    options: { encoding: "utf-8"; mode: number; flag: "wx" },
  ) => Promise<void>;
  rename: (from: string, to: string) => Promise<void>;
  rm: (path: string) => Promise<void>;
  readFile: (path: string, encoding: "utf-8") => Promise<string>;
  existsSync: (path: string) => boolean;
}

const preUpdateConfigSnapshotsWritten = new Set<string>();

/**
 * Captures the first on-disk config state for an update attempt.
 *
 * The snapshot is outside the rotating `.bak` ring so repeated writes during
 * one process keep an operator-visible rollback point for the original file.
 * It publishes through a same-directory rename so a crash mid-write cannot
 * truncate the previous rollback point.
 */
export async function createPreUpdateConfigSnapshot(params: {
  configPath: string;
  fs: PreUpdateSnapshotFs;
}): Promise<void> {
  if (!params.fs.existsSync(params.configPath)) {
    return;
  }
  const snapshotKey = path.resolve(params.configPath);
  if (preUpdateConfigSnapshotsWritten.has(snapshotKey)) {
    return;
  }
  // Mark before I/O so concurrent callers coalesce onto the in-flight snapshot attempt.
  preUpdateConfigSnapshotsWritten.add(snapshotKey);
  const snapshotPath = `${params.configPath}.pre-update`;
  const tempPath = `${snapshotPath}.${randomUUID()}.tmp`;
  try {
    const content = await params.fs.readFile(params.configPath, "utf-8");
    await params.fs.writeFile(tempPath, content, {
      encoding: "utf-8",
      mode: 0o600,
      flag: "wx",
    });
    await params.fs.rename(tempPath, snapshotPath);
  } catch {
    // Best-effort: let the update continue, but allow its later snapshot pass to retry.
    try {
      await params.fs.rm(tempPath);
    } catch {
      // The temp file may not exist yet; the marker reset below still allows a retry.
    }
    preUpdateConfigSnapshotsWritten.delete(snapshotKey);
  }
}
