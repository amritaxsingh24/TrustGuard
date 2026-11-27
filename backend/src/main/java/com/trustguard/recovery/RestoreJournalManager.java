package com.trustguard.recovery;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustguard.audit.AuditLogService;
import com.trustguard.crypto.ProtectedKeyStore;
import com.trustguard.entity.RestoreCommitMarkerEntity;
import com.trustguard.exception.ServiceUnavailableRecoveryException;
import com.trustguard.repository.RestoreCommitMarkerRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Stream;

/**
 * Durable file-backed crash-recovery journal coordinating coupled keystore replacement and DB commit markers.
 */
@Component
public class RestoreJournalManager {

    private static final Logger log = LoggerFactory.getLogger(RestoreJournalManager.class);
    public static final String JOURNAL_FORMAT_V2 = "tg-rst-journal-v2";

    public enum JournalState {
        PREPARING,
        KEYSTORE_STAGED,
        KEYSTORE_PUBLISHING,
        DB_COMMITTING,
        DB_COMMITTED,
        COMPLETED,
        ROLLED_BACK,
        FAILED_LOCKED
    }

    public record RestoreJournal(
            String formatVersion,
            String restoreId,
            String backupId,
            JournalState state,
            boolean prePresent,
            String preFile,
            String preSha256,
            String stagedFile,
            String stagedSha256,
            String updatedAt,
            String failureReason
    ) {
    }

    private final ProtectedKeyStore keyStore;
    private final RestoreCommitMarkerRepository commitMarkerRepository;
    private final SecurityStateCoordinator coordinator;
    private final StartupRecoveryState recoveryState;
    private final AuditLogService auditLogService;
    private final ObjectMapper objectMapper;

    public RestoreJournalManager(
            ProtectedKeyStore keyStore,
            RestoreCommitMarkerRepository commitMarkerRepository,
            SecurityStateCoordinator coordinator,
            StartupRecoveryState recoveryState,
            AuditLogService auditLogService,
            ObjectMapper objectMapper
    ) {
        this.keyStore = keyStore;
        this.commitMarkerRepository = commitMarkerRepository;
        this.coordinator = coordinator;
        this.recoveryState = recoveryState;
        this.auditLogService = auditLogService;
        this.objectMapper = objectMapper;
    }

    public RestoreJournal beginPrepare(String backupId) {
        String restoreId = "rst-" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        String preFile = restoreId + ".keystore.pre";
        String stagedFile = restoreId + ".keystore.staged";
        Path prePath = null;
        try {
            Path recoveryDir = keyStore.getRecoveryDirectory();
            Files.createDirectories(recoveryDir);

            Optional<byte[]> preBytes = keyStore.readLiveKeystoreRawBytesIfPresent();
            boolean prePresent = preBytes.isPresent();
            String preSha256 = null;
            if (prePresent) {
                prePath = recoveryDir.resolve(preFile);
                FileDurabilityUtil.writeBytesAtomicallyDurable(prePath, preBytes.get());
                preSha256 = FileDurabilityUtil.sha256Hex(prePath);
            }

            RestoreJournal journal = new RestoreJournal(
                    JOURNAL_FORMAT_V2,
                    restoreId,
                    backupId,
                    JournalState.PREPARING,
                    prePresent,
                    prePresent ? preFile : null,
                    preSha256,
                    stagedFile,
                    null,
                    Instant.now().toString(),
                    null
            );
            writeJournal(journal);
            return journal;
        } catch (IOException | RuntimeException ex) {
            if (prePath != null) {
                try {
                    Files.deleteIfExists(prePath);
                } catch (IOException ignored) {
                }
            }
            throw new IllegalStateException("Failed to initialize restore journal", ex);
        }
    }

    public RestoreJournal stageKeystore(RestoreJournal journal, byte[] stagedBytes) {
        try {
            Path stagedPath = resolveRecoveryFile(journal.stagedFile());
            FileDurabilityUtil.writeBytesAtomicallyDurable(stagedPath, stagedBytes);
            String stagedSha = FileDurabilityUtil.sha256Hex(stagedPath);
            RestoreJournal next = new RestoreJournal(
                    journal.formatVersion(),
                    journal.restoreId(),
                    journal.backupId(),
                    JournalState.KEYSTORE_STAGED,
                    journal.prePresent(),
                    journal.preFile(),
                    journal.preSha256(),
                    journal.stagedFile(),
                    stagedSha,
                    Instant.now().toString(),
                    null
            );
            writeJournal(next);
            return next;
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to stage restore keystore snapshot", ex);
        }
    }

    public RestoreJournal publishStagedKeystore(RestoreJournal journal) {
        RestoreJournal publishing = withState(journal, JournalState.KEYSTORE_PUBLISHING, null);
        writeJournal(publishing);
        try {
            Path stagedPath = resolveRecoveryFile(publishing.stagedFile());
            Path livePath = keyStore.getKeystorePath();
            if (livePath.getParent() != null) {
                Files.createDirectories(livePath.getParent());
            }
            FileDurabilityUtil.enforceOwnerOnlyPermissions(stagedPath);
            try {
                Files.move(stagedPath, livePath, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException ex) {
                Files.move(stagedPath, livePath, StandardCopyOption.REPLACE_EXISTING);
            }
            FileDurabilityUtil.enforceOwnerOnlyPermissions(livePath);
            FileDurabilityUtil.fsyncDirectory(livePath.getParent());

            String actualLiveSha = FileDurabilityUtil.sha256Hex(livePath);
            if (!actualLiveSha.equals(publishing.stagedSha256())) {
                throw new IllegalStateException("Published keystore SHA-256 mismatch after atomic move");
            }
            return publishing;
        } catch (IOException ex) {
            throw new IllegalStateException("Failed publishing staged keystore to " + keyStore.getKeystorePath(), ex);
        }
    }

    public RestoreJournal markDbCommitting(RestoreJournal journal) {
        RestoreJournal next = withState(journal, JournalState.DB_COMMITTING, null);
        writeJournal(next);
        return next;
    }

    public RestoreJournal markDbCommitted(RestoreJournal journal) {
        RestoreJournal next = withState(journal, JournalState.DB_COMMITTED, null);
        writeJournal(next);
        return next;
    }

    public void completeAndCleanup(RestoreJournal journal) {
        try {
            Optional<RestoreCommitMarkerEntity> marker = commitMarkerRepository.findByRestoreIdAndStagedSha256(
                    journal.restoreId(), journal.stagedSha256());
            if (marker.isEmpty()) {
                enterFailedLockedState(journal, "Cannot delete pre-restore snapshot: missing DB commit marker for restore " + journal.restoreId());
            }
            Path livePath = keyStore.getKeystorePath();
            if (!Files.isRegularFile(livePath)
                    || !FileDurabilityUtil.sha256Hex(livePath).equals(journal.stagedSha256())) {
                enterFailedLockedState(journal, "Cannot finalize restore: live keystore hash does not match staged commit hash");
            }
            RestoreJournal completed = withState(journal, JournalState.COMPLETED, null);
            writeJournal(completed);
            deleteArtifactQuietly(completed.preFile());
            deleteArtifactQuietly(completed.stagedFile());
            deleteJournalFileQuietly(completed.restoreId());
        } catch (ServiceUnavailableRecoveryException ex) {
            throw ex;
        } catch (Throwable ex) {
            enterFailedLockedState(journal, "Final restore cleanup failed: " + ex.getMessage());
        }
    }

    public void rollbackOrFailClosed(RestoreJournal journal, String causeMessage) {
        try {
            if (journal.stagedSha256() != null
                    && commitMarkerRepository.findByRestoreIdAndStagedSha256(journal.restoreId(), journal.stagedSha256()).isPresent()) {
                // DB already committed cleanly -> must complete forward instead of deleting DB changes
                reconcileSingleJournal(journal);
                return;
            }

            if (!journal.prePresent()) {
                Path livePath = keyStore.getKeystorePath();
                Files.deleteIfExists(livePath);
                FileDurabilityUtil.fsyncDirectory(livePath.getParent());
                if (Files.exists(livePath)) {
                    enterFailedLockedState(journal, "Rollback aborted: failed removing uncommitted live keystore (" + livePath + ")");
                }
                keyStore.clearEntriesWithoutLiveFile();

                RestoreJournal rolledBack = withState(journal, JournalState.ROLLED_BACK, causeMessage);
                writeJournal(rolledBack);
                deleteArtifactQuietly(rolledBack.stagedFile());
                deleteJournalFileQuietly(rolledBack.restoreId());

                safeAudit("system", "RESTORE_ROLLED_BACK", journal.backupId(),
                        "Rolled back interrupted restore " + journal.restoreId() + " with no prior keystore: " + causeMessage);
                return;
            }

            Path prePath = resolveRecoveryFile(journal.preFile());
            if (!Files.isRegularFile(prePath)) {
                enterFailedLockedState(journal, "Rollback aborted: pre-restore snapshot missing (" + prePath + ")");
            }
            String actualPreSha = FileDurabilityUtil.sha256Hex(prePath);
            if (journal.preSha256() == null || !journal.preSha256().equals(actualPreSha)) {
                enterFailedLockedState(journal, "Rollback aborted: pre-restore snapshot SHA-256 verification failed");
            }

            Path livePath = keyStore.getKeystorePath();
            FileDurabilityUtil.copyFileViaTempDurable(prePath, livePath);
            String liveAfterSha = FileDurabilityUtil.sha256Hex(livePath);
            if (!journal.preSha256().equals(liveAfterSha)) {
                enterFailedLockedState(journal, "Rollback aborted: restored live keystore hash mismatch");
            }
            keyStore.reloadFromDisk();

            RestoreJournal rolledBack = withState(journal, JournalState.ROLLED_BACK, causeMessage);
            writeJournal(rolledBack);
            deleteArtifactQuietly(rolledBack.stagedFile());
            deleteArtifactQuietly(rolledBack.preFile());
            deleteJournalFileQuietly(rolledBack.restoreId());

            safeAudit("system", "RESTORE_ROLLED_BACK", journal.backupId(),
                    "Rolled back interrupted restore " + journal.restoreId() + ": " + causeMessage);
        } catch (ServiceUnavailableRecoveryException ex) {
            throw ex;
        } catch (Throwable ex) {
            enterFailedLockedState(journal, "Interrupted restore rollback failed: " + ex.getMessage());
        }
    }

    /**
     * Reconciles all pending restore journals on disk against DB commit markers.
     * Enters persistent failed-recovery lock (blocking HTTP traffic with 503) if any journal cannot safely
     * complete forward or roll back.
     */
    public void reconcilePendingRestoreJournals() {
        coordinator.runWithRecoveryWriteLock(() -> {
            Path recoveryDir = keyStore.getRecoveryDirectory();
            if (!Files.isDirectory(recoveryDir)) {
                return;
            }
            purgeLeftoverTempFiles(recoveryDir);

            List<Path> journalFiles;
            try (Stream<Path> stream = Files.list(recoveryDir)) {
                journalFiles = stream
                        .filter(p -> Files.isRegularFile(p) && p.getFileName().toString().endsWith(".journal.json"))
                        .sorted(Comparator.comparing(p -> p.getFileName().toString()))
                        .toList();
            } catch (IOException ex) {
                recoveryState.markFailedRecovery("Unable to enumerate restore recovery directory: " + ex.getMessage());
                throw new ServiceUnavailableRecoveryException("RECOVERY_FAILED_LOCKED",
                        "Unable to enumerate restore recovery directory");
            }

            for (Path journalPath : journalFiles) {
                RestoreJournal journal;
                try {
                    journal = objectMapper.readValue(Files.readString(journalPath), RestoreJournal.class);
                } catch (IOException ex) {
                    String msg = "Corrupted restore journal file cannot be parsed: " + journalPath.getFileName();
                    recoveryState.markFailedRecovery(msg);
                    throw new ServiceUnavailableRecoveryException("RECOVERY_FAILED_LOCKED", msg);
                }
                reconcileSingleJournal(journal);
            }
        });
    }

    /**
     * Called only after a later verified recovery succeeds cleanly to resolve any historical failed-locked
     * or un-upgraded interrupted journal artifacts left on disk (e.g., when persisting FAILED_LOCKED itself
     * failed on a transient journal-write I/O error).
     */
    public void clearResolvedFailedJournals() {
        Path recoveryDir = keyStore.getRecoveryDirectory();
        if (!Files.isDirectory(recoveryDir)) {
            return;
        }
        try (Stream<Path> stream = Files.list(recoveryDir)) {
            for (Path p : stream.toList()) {
                String name = p.getFileName().toString();
                if (name.endsWith(".journal.json")) {
                    RestoreJournal j = objectMapper.readValue(Files.readString(p), RestoreJournal.class);
                    if (j.state() != JournalState.DB_COMMITTED) {
                        deleteArtifactQuietly(j.preFile());
                        deleteArtifactQuietly(j.stagedFile());
                        Files.deleteIfExists(p);
                    }
                }
            }
        } catch (IOException ex) {
            throw new IllegalStateException("Unable to clean resolved failed journal artifacts cleanly: " + ex.getMessage(), ex);
        }
    }

    private void reconcileSingleJournal(RestoreJournal journal) {
        try {
            if (journal.state() == JournalState.FAILED_LOCKED) {
                String msg = "Unresolved failed-recovery journal " + journal.restoreId()
                        + (journal.failureReason() != null ? ": " + journal.failureReason() : "");
                recoveryState.markFailedRecovery(msg);
                throw new ServiceUnavailableRecoveryException("RECOVERY_FAILED_LOCKED", msg);
            }

            if (journal.state() == JournalState.COMPLETED) {
                Optional<RestoreCommitMarkerEntity> marker = journal.stagedSha256() != null
                        ? commitMarkerRepository.findByRestoreIdAndStagedSha256(journal.restoreId(), journal.stagedSha256())
                        : Optional.empty();
                if (marker.isEmpty()) {
                    enterFailedLockedState(journal, "Terminal COMPLETED journal missing DB commit marker for " + journal.restoreId());
                }
                Path livePath = keyStore.getKeystorePath();
                if (!Files.isRegularFile(livePath)
                        || !FileDurabilityUtil.sha256Hex(livePath).equals(journal.stagedSha256())) {
                    enterFailedLockedState(journal, "Terminal COMPLETED journal live keystore missing or hash mismatch for " + journal.restoreId());
                }
                keyStore.reloadFromDisk();
                deleteArtifactQuietly(journal.stagedFile());
                deleteArtifactQuietly(journal.preFile());
                deleteJournalFileQuietly(journal.restoreId());
                return;
            }

            if (journal.state() == JournalState.ROLLED_BACK) {
                Path livePath = keyStore.getKeystorePath();
                if (journal.prePresent()) {
                    if (!Files.isRegularFile(livePath)
                            || journal.preSha256() == null
                            || !FileDurabilityUtil.sha256Hex(livePath).equals(journal.preSha256())) {
                        enterFailedLockedState(journal, "Terminal ROLLED_BACK journal live keystore missing or hash mismatch for " + journal.restoreId());
                    }
                    keyStore.reloadFromDisk();
                } else {
                    Files.deleteIfExists(livePath);
                    FileDurabilityUtil.fsyncDirectory(livePath.getParent());
                    if (Files.exists(livePath)) {
                        enterFailedLockedState(journal, "Terminal ROLLED_BACK journal could not remove unexpected live keystore");
                    }
                    keyStore.clearEntriesWithoutLiveFile();
                }
                deleteArtifactQuietly(journal.stagedFile());
                deleteArtifactQuietly(journal.preFile());
                deleteJournalFileQuietly(journal.restoreId());
                return;
            }

            boolean dbCommitted = journal.stagedSha256() != null
                    && commitMarkerRepository.findByRestoreIdAndStagedSha256(journal.restoreId(), journal.stagedSha256()).isPresent();

            if (dbCommitted || journal.state() == JournalState.DB_COMMITTED) {
                recoverForward(journal);
                return;
            }

            // PREPARING or KEYSTORE_STAGED without DB commit marker
            if (journal.state() == JournalState.PREPARING || journal.state() == JournalState.KEYSTORE_STAGED) {
                Path livePath = keyStore.getKeystorePath();
                if (journal.prePresent()) {
                    if (!Files.isRegularFile(livePath)
                            || journal.preSha256() == null
                            || !FileDurabilityUtil.sha256Hex(livePath).equals(journal.preSha256())) {
                        rollbackOrFailClosed(journal, "Recovered pre-publish state after live keystore discrepancy");
                        return;
                    }
                    keyStore.reloadFromDisk();
                } else {
                    if (Files.exists(livePath)) {
                        rollbackOrFailClosed(journal, "Removed unexpected live keystore during pre-publish recovery");
                        return;
                    }
                    keyStore.clearEntriesWithoutLiveFile();
                }
                deleteArtifactQuietly(journal.stagedFile());
                deleteArtifactQuietly(journal.preFile());
                deleteJournalFileQuietly(journal.restoreId());
                return;
            }

            // KEYSTORE_PUBLISHING or DB_COMMITTING with NO DB commit marker -> must roll backward
            rollbackOrFailClosed(journal, "Interrupted restore before DB commit (" + journal.state() + ")");
        } catch (ServiceUnavailableRecoveryException ex) {
            throw ex;
        } catch (Throwable ex) {
            enterFailedLockedState(journal, "Startup journal reconciliation failed for " + journal.restoreId() + ": " + ex.getMessage());
        }
    }

    private void recoverForward(RestoreJournal journal) {
        try {
            if (journal.stagedSha256() == null || journal.stagedSha256().isBlank()) {
                enterFailedLockedState(journal, "Forward recovery rejected: missing stagedSha256 for restore " + journal.restoreId());
            }
            Optional<RestoreCommitMarkerEntity> marker = commitMarkerRepository.findByRestoreIdAndStagedSha256(
                    journal.restoreId(), journal.stagedSha256());
            if (marker.isEmpty()) {
                enterFailedLockedState(journal, "Forward recovery rejected: DB commit marker missing for restore " + journal.restoreId());
            }

            Path livePath = keyStore.getKeystorePath();
            String liveSha = Files.isRegularFile(livePath) ? FileDurabilityUtil.sha256Hex(livePath) : null;
            if (!journal.stagedSha256().equals(liveSha)) {
                Path stagedPath = resolveRecoveryFile(journal.stagedFile());
                if (!Files.isRegularFile(stagedPath)) {
                    enterFailedLockedState(journal, "Forward recovery failed: staged keystore missing and live keystore does not match committed hash");
                }
                String stagedActualSha = FileDurabilityUtil.sha256Hex(stagedPath);
                if (!journal.stagedSha256().equals(stagedActualSha)) {
                    enterFailedLockedState(journal, "Forward recovery failed: staged keystore SHA-256 mismatch");
                }
                FileDurabilityUtil.copyFileViaTempDurable(stagedPath, livePath);
                if (!journal.stagedSha256().equals(FileDurabilityUtil.sha256Hex(livePath))) {
                    enterFailedLockedState(journal, "Forward recovery failed: post-copy live keystore hash mismatch");
                }
                keyStore.reloadFromDisk();
                Files.deleteIfExists(stagedPath);
            } else {
                keyStore.reloadFromDisk();
                deleteArtifactQuietly(journal.stagedFile());
            }

            RestoreJournal completed = withState(journal, JournalState.COMPLETED, null);
            writeJournal(completed);
            deleteArtifactQuietly(completed.preFile());
            deleteJournalFileQuietly(completed.restoreId());

            safeAudit("system", "RESTORE_RECOVERED_FORWARD", journal.backupId(),
                    "Completed forward crash recovery for restore " + journal.restoreId());
        } catch (ServiceUnavailableRecoveryException ex) {
            throw ex;
        } catch (Throwable ex) {
            enterFailedLockedState(journal, "Forward crash recovery failed: " + ex.getMessage());
        }
    }

    public Path resolveRecoveryFile(String relativeName) {
        if (relativeName == null || relativeName.isBlank()) {
            throw new IllegalStateException("Recovery filename must not be blank");
        }
        return keyStore.getRecoveryDirectory().resolve(relativeName).toAbsolutePath().normalize();
    }

    public Path resolveJournalPath(String restoreId) {
        return keyStore.getRecoveryDirectory().resolve(restoreId + ".journal.json").toAbsolutePath().normalize();
    }

    private void enterFailedLockedState(RestoreJournal journal, String reason) {
        try {
            RestoreJournal failed = withState(journal, JournalState.FAILED_LOCKED, reason);
            writeJournal(failed);
        } catch (Exception writeEx) {
            log.error("Failed persisting FAILED_LOCKED journal state: {}", writeEx.getMessage());
        }
        recoveryState.markFailedRecovery(reason);
        safeAudit("system", "RESTORE_FAILED_LOCKED", journal.backupId(), reason);
        throw new ServiceUnavailableRecoveryException("RECOVERY_FAILED_LOCKED", reason);
    }

    private RestoreJournal withState(RestoreJournal journal, JournalState state, String failureReason) {
        return new RestoreJournal(
                journal.formatVersion(),
                journal.restoreId(),
                journal.backupId(),
                state,
                journal.prePresent(),
                journal.preFile(),
                journal.preSha256(),
                journal.stagedFile(),
                journal.stagedSha256(),
                Instant.now().toString(),
                failureReason
        );
    }

    public void writeJournal(RestoreJournal journal) {
        try {
            byte[] json = objectMapper.writerWithDefaultPrettyPrinter().writeValueAsBytes(journal);
            FileDurabilityUtil.writeBytesAtomicallyDurable(resolveJournalPath(journal.restoreId()), json);
        } catch (IOException ex) {
            throw new IllegalStateException("Failed writing durable restore journal for " + journal.restoreId(), ex);
        }
    }

    private void purgeLeftoverTempFiles(Path recoveryDir) {
        try (Stream<Path> stream = Files.list(recoveryDir)) {
            for (Path p : stream.toList()) {
                String name = p.getFileName().toString();
                if (name.endsWith(".tmp")) {
                    Files.deleteIfExists(p);
                }
            }
        } catch (IOException ex) {
            log.warn("Unable to clean leftover recovery temporary files: {}", ex.getMessage());
        }
    }

    private void deleteArtifactQuietly(String relativeName) {
        if (relativeName == null || relativeName.isBlank()) {
            return;
        }
        try {
            Files.deleteIfExists(resolveRecoveryFile(relativeName));
        } catch (IOException ex) {
            log.warn("Could not delete temporary recovery file {}: {}", relativeName, ex.getMessage());
        }
    }

    private void deleteJournalFileQuietly(String restoreId) {
        if (restoreId == null || restoreId.isBlank()) {
            return;
        }
        try {
            Files.deleteIfExists(resolveJournalPath(restoreId));
        } catch (IOException ex) {
            log.warn("Could not delete terminal restore journal {}: {}", restoreId, ex.getMessage());
        }
    }

    private void safeAudit(String actor, String action, String resource, String detail) {
        try {
            auditLogService.appendEvent(actor, action, resource, detail);
        } catch (Exception ex) {
            log.warn("Unable to append recovery audit event {}: {}", action, ex.getMessage());
        }
    }
}
