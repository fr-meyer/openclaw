import { REQUIRED_CONFIG_BACKUP_CAPABILITIES } from "./backup-rotation.js";
import { readConfigFileSnapshotForWrite } from "./io.js";
import { mutateConfigFile } from "./mutate.js";

export async function loadPublisherPinConfigMutation() {
  return Object.freeze({
    CONFIG_MUTATION_CAPABILITIES: REQUIRED_CONFIG_BACKUP_CAPABILITIES,
    readConfigFileSnapshotForWrite: () => readConfigFileSnapshotForWrite(),
    mutateConfigFile: <T>(params: Parameters<typeof mutateConfigFile<T>>[0]) => {
      const { afterWrite, baseHash, writeOptions, mutate } = params;
      if (
        params.base !== "source" ||
        typeof baseHash !== "string" ||
        !/^[a-f0-9]{64}$/.test(baseHash) ||
        params.io !== undefined ||
        afterWrite?.mode !== "none" ||
        writeOptions?.requireBackup !== true ||
        !writeOptions.expectedConfigPath ||
        typeof writeOptions.assertCurrent !== "function" ||
        typeof writeOptions.beforeCommit !== "function" ||
        typeof mutate !== "function"
      ) {
        throw new Error("Publisher pin update requires an admitted source and mandatory backup.");
      }
      return mutateConfigFile<T>({
        base: "source",
        baseHash,
        afterWrite: { mode: "none", reason: afterWrite.reason },
        writeOptions: {
          requireBackup: true,
          expectedConfigPath: writeOptions.expectedConfigPath,
          skipOutputLogs: true,
          auditOrigin: "cli",
          assertCurrent: writeOptions.assertCurrent,
          beforeCommit: writeOptions.beforeCommit,
        },
        mutate,
      });
    },
  });
}
