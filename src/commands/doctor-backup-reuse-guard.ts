// The legacy proof belongs to a version-specific transfer. This build has no verifier for it.
export function assertNoLegacyDoctorBackupReuse(): void {
  if (process.env.OPENCLAW_DOCTOR_BACKUP_REUSE_PROOF !== undefined) {
    throw new Error("Legacy Doctor backup reuse proof is unsupported by this build.");
  }
}
