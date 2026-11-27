package com.trustguard.dto;

import java.time.Instant;

public record BackupResponse(
        String backupId,
        String createdBy,
        int keyVersionNumber,
        long revocationVersion,
        String checksumSha256,
        String verificationStatus,
        String restoreStatus,
        int itemCount,
        Instant createdAt,
        Instant verifiedAt,
        Instant restoredAt,
        String message,
        String authMode,
        String authKeyId,
        String keystoreBackupFile,
        String keystoreBackupSha256
) {
    public BackupResponse(
            String backupId,
            String createdBy,
            int keyVersionNumber,
            long revocationVersion,
            String checksumSha256,
            String verificationStatus,
            String restoreStatus,
            int itemCount,
            Instant createdAt,
            Instant verifiedAt,
            Instant restoredAt,
            String message
    ) {
        this(
                backupId, createdBy, keyVersionNumber, revocationVersion, checksumSha256,
                verificationStatus, restoreStatus, itemCount, createdAt, verifiedAt, restoredAt,
                message, null, null, null, null
        );
    }
}
