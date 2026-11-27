package com.trustguard.recovery;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustguard.audit.AuditLogService;
import com.trustguard.crypto.PostQuantumCryptoService;
import com.trustguard.crypto.ProtectedKeyStore;
import com.trustguard.dto.BackupResponse;
import com.trustguard.entity.BackupItemEntity;
import com.trustguard.entity.BackupRecordEntity;
import com.trustguard.entity.DeviceEntity;
import com.trustguard.entity.KeyVersionEntity;
import com.trustguard.entity.ResourceEntity;
import com.trustguard.entity.RestoreCommitMarkerEntity;
import com.trustguard.entity.RevocationEntity;
import com.trustguard.entity.SecureMessageEntity;
import com.trustguard.entity.SimulatedNodeEntity;
import com.trustguard.entity.UserEntity;
import com.trustguard.exception.IntegrityViolationException;
import com.trustguard.exception.ResourceNotFoundException;
import com.trustguard.exception.ServiceUnavailableRecoveryException;
import com.trustguard.messaging.SecureMessagingService;
import com.trustguard.repository.BackupItemRepository;
import com.trustguard.repository.BackupRecordRepository;
import com.trustguard.repository.DeviceRepository;
import com.trustguard.repository.KeyVersionRepository;
import com.trustguard.repository.ResourceRepository;
import com.trustguard.repository.RestoreCommitMarkerRepository;
import com.trustguard.repository.RevocationRepository;
import com.trustguard.repository.SecureMessageRepository;
import com.trustguard.repository.SimulatedNodeRepository;
import com.trustguard.repository.UserRepository;
import com.trustguard.security.JwtService;
import com.trustguard.security.SecurityUtils;
import com.trustguard.service.KeyManagementService;
import com.trustguard.service.SecurityPersistenceService;
import com.trustguard.util.CanonicalJsonUtil;
import com.trustguard.util.HashUtil;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

@Service
public class BackupRecoveryService {

    /**
     * Test hook for deterministic crash simulation during staged restoration.
     * Kept package/public for integration tests only; null in normal runtime.
     */
    public interface RestoreCrashHook {
        default void afterKeystorePublishBeforeDbCommit(String restoreId) {}
        default void afterDbCommitBeforeCleanup(String restoreId) {}
        /** Fires inside finalizeVerifiedRecoveryAndMarkReady(), after journal cleanup and before orphaned-ephemeral reconciliation. */
        default void afterCleanupBeforeEphemeralReconcile(String restoreId) {}
        /** Fires inside finalizeVerifiedRecoveryAndMarkReady(), after orphaned-ephemeral reconciliation and before JWT reload. */
        default void afterEphemeralReconcileBeforeJwtReload(String restoreId) {}
    }

    private final BackupRecordRepository backupRecordRepository;
    private final BackupItemRepository backupItemRepository;
    private final DeviceRepository deviceRepository;
    private final KeyVersionRepository keyVersionRepository;
    private final RevocationRepository revocationRepository;
    private final ResourceRepository resourceRepository;
    private final SimulatedNodeRepository nodeRepository;
    private final UserRepository userRepository;
    private final SecureMessageRepository messageRepository;
    private final RestoreCommitMarkerRepository commitMarkerRepository;
    private final KeyManagementService keyManagementService;
    private final PostQuantumCryptoService cryptoService;
    private final ProtectedKeyStore keyStore;
    private final KeyBackupVerifier keyBackupVerifier;
    private final RestoreJournalManager restoreJournalManager;
    private final SecurityStateCoordinator coordinator;
    private final StartupRecoveryState recoveryState;
    private final SecureMessagingService messagingService;
    private final JwtService jwtService;
    private final AuditLogService auditLogService;
    private final SecurityPersistenceService persistenceService;
    private final ObjectMapper objectMapper;

    private volatile RestoreCrashHook restoreCrashHook;

    public BackupRecoveryService(
            BackupRecordRepository backupRecordRepository,
            BackupItemRepository backupItemRepository,
            DeviceRepository deviceRepository,
            KeyVersionRepository keyVersionRepository,
            RevocationRepository revocationRepository,
            ResourceRepository resourceRepository,
            SimulatedNodeRepository nodeRepository,
            UserRepository userRepository,
            SecureMessageRepository messageRepository,
            RestoreCommitMarkerRepository commitMarkerRepository,
            KeyManagementService keyManagementService,
            PostQuantumCryptoService cryptoService,
            ProtectedKeyStore keyStore,
            KeyBackupVerifier keyBackupVerifier,
            RestoreJournalManager restoreJournalManager,
            SecurityStateCoordinator coordinator,
            StartupRecoveryState recoveryState,
            SecureMessagingService messagingService,
            JwtService jwtService,
            AuditLogService auditLogService,
            SecurityPersistenceService persistenceService,
            ObjectMapper objectMapper
    ) {
        this.backupRecordRepository = backupRecordRepository;
        this.backupItemRepository = backupItemRepository;
        this.deviceRepository = deviceRepository;
        this.keyVersionRepository = keyVersionRepository;
        this.revocationRepository = revocationRepository;
        this.resourceRepository = resourceRepository;
        this.nodeRepository = nodeRepository;
        this.userRepository = userRepository;
        this.messageRepository = messageRepository;
        this.commitMarkerRepository = commitMarkerRepository;
        this.keyManagementService = keyManagementService;
        this.cryptoService = cryptoService;
        this.keyStore = keyStore;
        this.keyBackupVerifier = keyBackupVerifier;
        this.restoreJournalManager = restoreJournalManager;
        this.coordinator = coordinator;
        this.recoveryState = recoveryState;
        this.messagingService = messagingService;
        this.jwtService = jwtService;
        this.auditLogService = auditLogService;
        this.persistenceService = persistenceService;
        this.objectMapper = objectMapper;
    }

    public void setRestoreCrashHook(RestoreCrashHook restoreCrashHook) {
        this.restoreCrashHook = restoreCrashHook;
    }

    public List<BackupResponse> listBackups() {
        return coordinator.withReadLock(() -> backupRecordRepository.findAllByOrderByCreatedAtDesc().stream()
                .map(b -> toDto(b, "Coupled DB + encrypted keystore backup (HKDF-SHA-256 authenticated)"))
                .toList());
    }

    public BackupResponse createBackup() {
        auditLogService.ensureIntegrityHealthy();
        String actor = SecurityUtils.currentUsername();
        return coordinator.withWriteLock(() -> {
            String backupId = "bak-" + UUID.randomUUID().toString().substring(0, 10);
            Instant now = Instant.now();
            Path ksBackupPath = keyStore.getBackupsDirectory().resolve(backupId + ".keystore.enc");

            try {
                return persistenceService.inTransaction(() -> {
                    KeyVersionEntity activeKey = keyManagementService.getActiveCommittedKey();
                    long latestRevocationVersion = revocationRepository.findTopByOrderByRevocationVersionDesc()
                            .map(RevocationEntity::getRevocationVersion)
                            .orElse(0L);

                    List<Map<String, Object>> deviceSnapshots = deviceRepository.findAllByOrderByEnrolledAtDesc().stream()
                            .map(d -> {
                                Map<String, Object> m = new LinkedHashMap<>();
                                m.put("deviceUid", d.getDeviceUid());
                                m.put("ownerUsername", d.getOwner().getUsername());
                                m.put("status", d.getStatus());
                                m.put("revokedAt", d.getRevokedAt() != null ? d.getRevokedAt().toString() : null);
                                m.put("publicKeyFingerprint", d.getPublicKeyFingerprint());
                                return m;
                            })
                            .toList();

                    List<Map<String, Object>> resourceSnapshots = resourceRepository.findAllByOrderByIdAsc().stream()
                            .map(r -> {
                                Map<String, Object> m = new LinkedHashMap<>();
                                m.put("resourceKey", r.getResourceKey());
                                m.put("title", r.getTitle());
                                m.put("ownerUsername", r.getOwner().getUsername());
                                m.put("allowedServices", r.getAllowedServices());
                                m.put("classification", r.getClassification());
                                m.put("keyAlias", r.getActiveKeyVersion().getKeyAlias());
                                m.put("activeKeyVersion", r.getActiveKeyVersion().getVersionNumber());
                                m.put("contentCiphertextB64", r.getContentCiphertextB64());
                                m.put("contentIvB64", r.getContentIvB64());
                                m.put("contentAad", r.getContentAad());
                                return m;
                            })
                            .toList();

                    // Export AES-256-GCM encrypted keystore snapshot consistently coupled to DB state:
                    // omit one-time ephemeral messaging keys (forward secrecy) and only include key/device entries
                    // belonging to persisted DB rows in this backup.
                    Set<String> backedUpKeyIds = new HashSet<>();
                    Map<String, Integer> aliasKeyVersions = new LinkedHashMap<>();
                    for (KeyVersionEntity kv : keyVersionRepository.findAll()) {
                        aliasKeyVersions.merge(kv.getKeyAlias(), kv.getVersionNumber(), Math::max);
                        backedUpKeyIds.add(KeyManagementService.dekSecretId(kv.getKeyAlias(), kv.getVersionNumber()));
                        backedUpKeyIds.add(KeyManagementService.kemPrivSecretId(kv.getKeyAlias(), kv.getVersionNumber()));
                        if (KeyManagementService.DEFAULT_ALIAS.equals(kv.getKeyAlias())) {
                            backedUpKeyIds.add("key-v" + kv.getVersionNumber() + "-dek");
                        }
                    }
                    Set<String> backedUpDeviceKeyIds = new HashSet<>();
                    for (Map<String, Object> d : deviceSnapshots) {
                        String uid = String.valueOf(d.get("deviceUid"));
                        backedUpDeviceKeyIds.add(uid + "-kem-priv");
                        backedUpDeviceKeyIds.add(uid + "-dsa-priv");
                    }
                    byte[] rawKsSnapshot = keyStore.exportEncryptedSnapshotBytes(true, keyId -> {
                        if (keyId.startsWith("key-")) {
                            return backedUpKeyIds.contains(keyId);
                        }
                        if (keyId.startsWith("dev-")) {
                            return backedUpDeviceKeyIds.contains(keyId);
                        }
                        return true;
                    });
                    String ksSha256 = HashUtil.sha256Hex(rawKsSnapshot);
                    String ksContentB64 = Base64.getEncoder().encodeToString(rawKsSnapshot);
                    String ksFilename = ksBackupPath.getFileName().toString();

                    Map<String, Object> snapshot = new LinkedHashMap<>();
                    snapshot.put("backupId", backupId);
                    snapshot.put("committedKeyVersion", activeKey.getVersionNumber());
                    snapshot.put("aliasKeyVersions", aliasKeyVersions);
                    snapshot.put("revocationVersion", latestRevocationVersion);
                    snapshot.put("devices", deviceSnapshots);
                    snapshot.put("resources", resourceSnapshots);
                    snapshot.put("keystoreBackupFile", ksFilename);
                    snapshot.put("keystoreBackupSha256", ksSha256);
                    snapshot.put("createdAt", now.toString());

                    String canonicalSnapshot = CanonicalJsonUtil.toCanonicalJson(snapshot);
                    String checksum = HashUtil.sha256Hex(canonicalSnapshot);

                    BackupRecordEntity record = new BackupRecordEntity();
                    record.setBackupId(backupId);
                    record.setCreatedBy(actor);
                    record.setKeyVersionNumber(activeKey.getVersionNumber());
                    record.setRevocationVersion(latestRevocationVersion);
                    record.setChecksumSha256(checksum);
                    record.setVerificationStatus("VERIFIED");
                    record.setRestoreStatus("NOT_RESTORED");
                    record.setItemCount(deviceSnapshots.size() + resourceSnapshots.size());
                    record.setPayloadSnapshotJson(canonicalSnapshot);
                    record.setCreatedAt(now);
                    record.setVerifiedAt(now);
                    record.setKeystoreBackupFile(ksFilename);
                    record.setKeystoreBackupSha256(ksSha256);

                    try (KeyBackupVerifier.DerivedBackupKey signingKey = keyBackupVerifier.activeSigningKey()) {
                        record.setAuthMode(signingKey.authMode());
                        record.setAuthKeyId(signingKey.authKeyId());

                        String envelopeHmac = keyBackupVerifier.computeKeystoreEnvelopeHmac(
                                signingKey, backupId, checksum, ksSha256, ksContentB64);

                        Map<String, Object> envelope = new LinkedHashMap<>();
                        envelope.put("formatVersion", KeyBackupVerifier.KEYSTORE_BACKUP_FORMAT_V2);
                        envelope.put("backupId", backupId);
                        envelope.put("createdAt", now.toString());
                        envelope.put("authMode", signingKey.authMode());
                        envelope.put("authKeyId", signingKey.authKeyId());
                        envelope.put("payloadChecksumSha256", checksum);
                        envelope.put("keystoreSha256", ksSha256);
                        envelope.put("keystoreContentB64", ksContentB64);
                        envelope.put("envelopeHmacSha256", envelopeHmac);

                        byte[] envelopeBytes = objectMapper.writerWithDefaultPrettyPrinter().writeValueAsBytes(envelope);
                        FileDurabilityUtil.writeBytesAtomicallyDurable(ksBackupPath, envelopeBytes);

                        String dbHmac = keyBackupVerifier.computeSnapshotHmac(
                                signingKey,
                                backupId,
                                record.getKeyVersionNumber(),
                                record.getRevocationVersion(),
                                checksum,
                                ksFilename,
                                ksSha256,
                                canonicalSnapshot
                        );
                        record.setHmacSha256(dbHmac);
                    } catch (IOException ex) {
                        throw new IllegalStateException("Failed writing coupled encrypted keystore backup", ex);
                    }

                    record = backupRecordRepository.save(record);

                    List<BackupItemEntity> items = new ArrayList<>();
                    for (Map<String, Object> d : deviceSnapshots) {
                        String json = CanonicalJsonUtil.toCanonicalJson(d);
                        BackupItemEntity item = new BackupItemEntity();
                        item.setBackupRecord(record);
                        item.setItemType("DEVICE_STATE");
                        item.setItemKey(String.valueOf(d.get("deviceUid")));
                        item.setItemChecksumSha256(HashUtil.sha256Hex(json));
                        item.setSerializedDataJson(json);
                        items.add(item);
                    }
                    for (Map<String, Object> r : resourceSnapshots) {
                        String json = CanonicalJsonUtil.toCanonicalJson(r);
                        BackupItemEntity item = new BackupItemEntity();
                        item.setBackupRecord(record);
                        item.setItemType("RESOURCE_CIPHERTEXT");
                        item.setItemKey(String.valueOf(r.get("resourceKey")));
                        item.setItemChecksumSha256(HashUtil.sha256Hex(json));
                        item.setSerializedDataJson(json);
                        items.add(item);
                    }
                    backupItemRepository.saveAll(items);

                    auditLogService.appendEvent(
                            actor,
                            "BACKUP_CREATED",
                            backupId,
                            "Created coupled HMAC-authenticated DB + encrypted keystore backup (key v"
                                    + activeKey.getVersionNumber()
                                    + ", authMode=" + record.getAuthMode()
                                    + ", authKeyId=" + record.getAuthKeyId()
                                    + ", sha256=" + checksum.substring(0, 12) + ")"
                    );
                    return toDto(record, "Created and HKDF-HMAC verified coupled DB + encrypted keystore backup");
                });
            } catch (RuntimeException ex) {
                try {
                    Files.deleteIfExists(ksBackupPath);
                } catch (IOException ignored) {
                }
                throw ex;
            }
        });
    }

    private BackupRecordEntity resolveBackup(String identifier) {
        if (identifier != null && identifier.matches("\\d+")) {
            return backupRecordRepository.findById(Long.parseLong(identifier))
                    .orElseThrow(() -> new ResourceNotFoundException("Backup not found: " + identifier));
        }
        return backupRecordRepository.findByBackupId(identifier)
                .orElseThrow(() -> new ResourceNotFoundException("Backup not found: " + identifier));
    }

    public BackupResponse verifyBackup(String identifier) {
        auditLogService.ensureIntegrityHealthy();
        return coordinator.withReadLock(() -> {
            BackupRecordEntity probe = resolveBackup(identifier);
            VerifiedBackupArtifact verified = verifyCoupledBackup(probe, true, false);
            boolean valid = verified.valid();

            BackupRecordEntity updated = persistenceService.inRequiresNew(() -> {
                BackupRecordEntity rec = resolveBackup(identifier);
                rec.setVerificationStatus(valid ? "VERIFIED" : "CORRUPTED");
                rec.setVerifiedAt(Instant.now());
                return backupRecordRepository.save(rec);
            });

            auditLogService.appendEvent(
                    currentActorOrSystem(),
                    valid ? "BACKUP_VERIFIED" : "BACKUP_VERIFICATION_FAILED",
                    updated.getBackupId(),
                    valid
                            ? "Coupled backup HMAC + SHA-256 verified (" + updated.getAuthMode() + "/" + updated.getAuthKeyId() + ")"
                            : "CORRUPTED or unverified backup detected: " + verified.failureReason()
            );
            return toDto(updated, valid
                    ? "Coupled DB + keystore backup HMAC & checksum verified"
                    : "Backup integrity mismatch (" + verified.failureReason() + "): CORRUPTED");
        });
    }

    public BackupResponse simulateCorruption(String identifier) {
        auditLogService.ensureIntegrityHealthy();
        return coordinator.withWriteLock(() -> persistenceService.inTransaction(() -> {
            BackupRecordEntity record = resolveBackup(identifier);
            record.setPayloadSnapshotJson(record.getPayloadSnapshotJson() + " ");
            record.setVerificationStatus("CORRUPTED");
            backupRecordRepository.save(record);
            auditLogService.appendEvent(
                    currentActorOrSystem(),
                    "BACKUP_CORRUPTION_SIMULATED",
                    record.getBackupId(),
                    "Simulated snapshot payload alteration to demonstrate HMAC/checksum verification rejection"
            );
            return toDto(record, "Simulated payload corruption applied (checksum no longer matches)");
        }));
    }

    /**
     * Verifies both DB snapshot and coupled encrypted keystore archive before mutating any state,
     * stages keystore replacement using {@link RestoreJournalManager}, commits DB changes + commit marker
     * atomically, reloads {@link ProtectedKeyStore}, and marks readiness ready only when verified recovery completes.
     */
    public BackupResponse restoreBackup(String identifier) {
        auditLogService.ensureIntegrityHealthy();
        String actor = currentActorOrSystem();
        return coordinator.withRecoveryWriteLock(() -> {
            boolean wasAlreadyFailedLocked = recoveryState.isFailedRecoveryLocked();
            recoveryState.markRecovering("Restoring backup " + identifier);
            boolean committedForward = false;
            boolean mutationStarted = false;
            boolean activeJournalCleaned = false;
            RestoreJournalManager.RestoreJournal journal = null;
            try {
                BackupRecordEntity probe = resolveBackup(identifier);
                VerifiedBackupArtifact verified = verifyCoupledBackup(probe, true, true);

                if (!verified.valid()) {
                    persistenceService.runInRequiresNew(() -> {
                        BackupRecordEntity failed = resolveBackup(identifier);
                        failed.setVerificationStatus("CORRUPTED");
                        failed.setRestoreStatus("REJECTED");
                        failed.setVerifiedAt(Instant.now());
                        backupRecordRepository.save(failed);
                    });
                    auditLogService.appendEvent(
                            actor,
                            "BACKUP_RESTORE_REJECTED",
                            probe.getBackupId(),
                            "Rejected restore of backup " + probe.getBackupId() + ": " + verified.failureReason()
                    );
                    String errCode = verified.missingAuthKey() ? "BACKUP_AUTH_KEY_UNAVAILABLE" : "BACKUP_CORRUPTED";
                    throw new IntegrityViolationException(
                            errCode,
                            "Restore rejected for backup " + probe.getBackupId() + ": " + verified.failureReason()
                    );
                }

                Map<String, Object> snapshot = verified.snapshot();

                // Preserve ephemeral keys strictly for active unexpired SENT messages
                Instant now = Instant.now();
                Instant activeCutoff = now.minusSeconds(messagingService.getPendingMessageTtlSeconds());
                Set<String> activeSentIds = messageRepository.findAll().stream()
                        .filter(m -> "SENT".equals(m.getStatus())
                                && m.getCreatedAt() != null
                                && m.getCreatedAt().isAfter(activeCutoff))
                        .map(SecureMessageEntity::getMessageId)
                        .collect(Collectors.toSet());

                // Protect all live key versions newer than the backup snapshot per alias (never comparing across aliases)
                Map<String, Integer> backedUpMaxVersionByAlias = extractBackedUpMaxVersionsByAlias(snapshot, probe.getKeyVersionNumber());
                Set<String> preserveNewerLiveKeyIds = new HashSet<>();
                for (KeyVersionEntity kv : keyVersionRepository.findAll()) {
                    Integer backedUpMax = backedUpMaxVersionByAlias.get(kv.getKeyAlias());
                    if (backedUpMax == null || kv.getVersionNumber() > backedUpMax) {
                        preserveNewerLiveKeyIds.add(KeyManagementService.dekSecretId(kv.getKeyAlias(), kv.getVersionNumber()));
                        preserveNewerLiveKeyIds.add(KeyManagementService.kemPrivSecretId(kv.getKeyAlias(), kv.getVersionNumber()));
                        if (KeyManagementService.DEFAULT_ALIAS.equals(kv.getKeyAlias())) {
                            preserveNewerLiveKeyIds.add("key-v" + kv.getVersionNumber() + "-dek");
                        }
                    }
                }

                byte[] mergedKeystoreBytes = keyStore.buildMergedKeystoreBytesForRestore(
                        verified.rawKeystoreSnapshotBytes(),
                        activeSentIds,
                        preserveNewerLiveKeyIds
                );

                // Recovery staging & durable journaled application
                journal = restoreJournalManager.beginPrepare(probe.getBackupId());
                mutationStarted = true;
                journal = restoreJournalManager.stageKeystore(journal, mergedKeystoreBytes);
                journal = restoreJournalManager.publishStagedKeystore(journal);

                if (restoreCrashHook != null) {
                    restoreCrashHook.afterKeystorePublishBeforeDbCommit(journal.restoreId());
                }

                // Make newly published backed-up keys visible to restoreResourceSnapshot re-wrapping inside the DB TX;
                // rollbackOrFailClosed() reloads .keystore.pre if the DB transaction does not commit.
                keyStore.reloadFromDisk();
                journal = restoreJournalManager.markDbCommitting(journal);
                final RestoreJournalManager.RestoreJournal activeJournal = journal;
                List<String> newlyRevokedAuditDetails = new ArrayList<>();

                BackupRecordEntity restoredRecord = persistenceService.inTransaction(() -> {
                    BackupRecordEntity record = resolveBackup(identifier);
                    Instant commitTime = Instant.now();

                    long nextRevocationVer = revocationRepository.findTopByOrderByRevocationVersionDesc()
                            .map(RevocationEntity::getRevocationVersion)
                            .orElse(0L);
                    List<SimulatedNodeEntity> nodes = nodeRepository.findAllByOrderByIdAsc();

                    @SuppressWarnings("unchecked")
                    List<Map<String, Object>> snapDevices = (List<Map<String, Object>>) snapshot.get("devices");
                    if (snapDevices != null) {
                        for (Map<String, Object> sd : snapDevices) {
                            String deviceUid = String.valueOf(sd.get("deviceUid"));
                            String snapStatus = String.valueOf(sd.get("status"));
                            Optional<DeviceEntity> existingDeviceOpt = deviceRepository.findByDeviceUid(deviceUid);
                            if (existingDeviceOpt.isPresent()) {
                                DeviceEntity device = existingDeviceOpt.get();
                                // Never un-revoke a device that has been revoked after the backup was taken!
                                if ("REVOKED".equals(snapStatus) && !"REVOKED".equals(device.getStatus())) {
                                    Instant revokeTime = Instant.now();
                                    device.setStatus("REVOKED");
                                    device.setRevokedAt(revokeTime);
                                    deviceRepository.save(device);

                                    UserEntity owner = device.getOwner();
                                    owner.setTokenVersion(owner.getTokenVersion() + 1L);
                                    userRepository.save(owner);

                                    nextRevocationVer++;
                                    Instant lastNodeTimestamp = revokeTime;
                                    for (SimulatedNodeEntity node : nodes) {
                                        node.setCurrentRevocationVersion(nextRevocationVer);
                                        Instant nodeEnforcedAt = Instant.now();
                                        node.setLastRevocationEnforcedAt(nodeEnforcedAt);
                                        node.setLastPropagationMs(Math.max(1L, Duration.between(revokeTime, nodeEnforcedAt).toMillis()));
                                        node.setLastHeartbeatAt(nodeEnforcedAt);
                                        lastNodeTimestamp = nodeEnforcedAt;
                                    }
                                    long propMs = Math.max(1L, Duration.between(revokeTime, lastNodeTimestamp).toMillis());

                                    RevocationEntity revocation = new RevocationEntity();
                                    revocation.setRevocationVersion(nextRevocationVer);
                                    revocation.setTargetType("DEVICE");
                                    revocation.setDevice(device);
                                    revocation.setUsername(owner.getUsername());
                                    revocation.setReason("Device revocation enforced during verified backup restore (" + record.getBackupId() + ")");
                                    revocation.setInitiatedBy(actor);
                                    revocation.setRevokedAt(revokeTime);
                                    revocation.setPropagationCompletedAt(lastNodeTimestamp);
                                    revocation.setPropagationLatencyMs(propMs);
                                    revocation.setNodesEnforcedCount(nodes.size());
                                    revocation.setTotalNodesCount(nodes.size());
                                    revocationRepository.save(revocation);

                                    newlyRevokedAuditDetails.add(device.getDeviceUid() + "|" + owner.getUsername() + "|"
                                            + nextRevocationVer + "|" + nodes.size() + "|" + propMs);
                                }
                            }
                        }
                    }

                    @SuppressWarnings("unchecked")
                    List<Map<String, Object>> snapResources = (List<Map<String, Object>>) snapshot.get("resources");
                    if (snapResources != null) {
                        for (Map<String, Object> sr : snapResources) {
                            restoreResourceSnapshot(sr, record.getKeyVersionNumber(), commitTime);
                        }
                    }

                    int currentActiveKeyVersion = keyManagementService.getActiveCommittedKey().getVersionNumber();
                    long currentRevocationVersion = revocationRepository.findTopByOrderByRevocationVersionDesc()
                            .map(RevocationEntity::getRevocationVersion)
                            .orElse(record.getRevocationVersion());

                    for (SimulatedNodeEntity node : nodes) {
                        node.setCurrentKeyVersion(Math.max(node.getCurrentKeyVersion(), currentActiveKeyVersion));
                        node.setCurrentRevocationVersion(Math.max(node.getCurrentRevocationVersion(), currentRevocationVersion));
                        node.setLastHeartbeatAt(commitTime);
                        nodeRepository.save(node);
                    }

                    record.setVerificationStatus("VERIFIED");
                    record.setRestoreStatus("RESTORED");
                    record.setVerifiedAt(commitTime);
                    record.setRestoredAt(commitTime);
                    record = backupRecordRepository.save(record);

                    RestoreCommitMarkerEntity commitMarker = new RestoreCommitMarkerEntity();
                    commitMarker.setRestoreId(activeJournal.restoreId());
                    commitMarker.setBackupId(record.getBackupId());
                    commitMarker.setStagedSha256(activeJournal.stagedSha256());
                    commitMarker.setCommittedAt(commitTime);
                    commitMarkerRepository.saveAndFlush(commitMarker);

                    return record;
                });

                journal = restoreJournalManager.markDbCommitted(journal);
                committedForward = true;

                if (restoreCrashHook != null) {
                    restoreCrashHook.afterDbCommitBeforeCleanup(journal.restoreId());
                }

                keyStore.reloadFromDisk();
                restoreJournalManager.completeAndCleanup(journal);
                activeJournalCleaned = true;
                final String completedRestoreId = journal.restoreId();
                restoreJournalManager.clearResolvedFailedJournals();

                int currentActiveKeyVersion = keyManagementService.getActiveCommittedKey().getVersionNumber();
                long currentRevocationVersion = revocationRepository.findTopByOrderByRevocationVersionDesc()
                        .map(RevocationEntity::getRevocationVersion)
                        .orElse(restoredRecord.getRevocationVersion());
                final BackupRecordEntity finalRestoredRecord = restoredRecord;

                finalizeVerifiedRecoveryAndMarkReady(true, () -> {
                    for (String revEntry : newlyRevokedAuditDetails) {
                        String[] p = revEntry.split("\\|", -1);
                        auditLogService.appendEvent(
                                actor,
                                "DEVICE_REVOKED",
                                p[0],
                                "Revoked " + p[0] + " via backup restore (owner=" + p[1]
                                        + "), revocationVersion=" + p[2]
                                        + ", enforced across " + p[3] + "/" + p[3] + " nodes in " + p[4] + "ms"
                        );
                    }

                    auditLogService.appendEvent(
                            actor,
                            "BACKUP_RESTORED",
                            finalRestoredRecord.getBackupId(),
                            "Restored verified coupled DB + encrypted keystore backup " + finalRestoredRecord.getBackupId()
                                    + " (key v" + currentActiveKeyVersion + ", revocation v" + currentRevocationVersion + ")"
                    );
                }, completedRestoreId, true);

                return toDto(finalRestoredRecord, "Restored verified backup & encrypted keystore; committed key v"
                        + currentActiveKeyVersion + " and revocation v" + currentRevocationVersion + " retained");
            } catch (Throwable ex) {
                if (ex instanceof Error err && "SimulatedProcessCrashError".equals(err.getClass().getSimpleName())) {
                    recoveryState.markFailedRecovery("Restore interrupted by simulated crash hook");
                    throw err;
                }
                if (!mutationStarted) {
                    if (!wasAlreadyFailedLocked && !recoveryState.isFailedRecoveryLocked()) {
                        recoveryState.markReady();
                    }
                    rethrowOriginal(ex);
                }
                if (activeJournalCleaned) {
                    throwFailedLockedRecovery(
                            ex,
                            null,
                            "Post-cleanup restore finalization failed: " + ex.getMessage()
                    );
                }
                try {
                    if (!committedForward) {
                        restoreJournalManager.rollbackOrFailClosed(journal, ex.getMessage());
                    } else {
                        restoreJournalManager.reconcilePendingRestoreJournals();
                    }
                    boolean hasLiveKeystore = committedForward || (journal != null && journal.prePresent());
                    finalizeVerifiedRecoveryAndMarkReady(!wasAlreadyFailedLocked, null,
                            journal != null ? journal.restoreId() : null, hasLiveKeystore);
                } catch (ServiceUnavailableRecoveryException recEx) {
                    throwPreservingExistingLock(ex, recEx);
                } catch (Throwable recEx) {
                    throwFailedLockedRecovery(
                            ex,
                            recEx,
                            (!committedForward
                                    ? "Interrupted restore rollback or post-recovery failed: "
                                    : "Post-commit recovery or post-recovery failed: ") + recEx.getMessage()
                    );
                }
                rethrowOriginal(ex);
                throw new IllegalStateException("Unreachable");
            }
        });
    }

    private void finalizeVerifiedRecoveryAndMarkReady(boolean allowMarkReady, Runnable beforeReadyAudit,
                                                      String restoreId, boolean reloadJwtKey) {
        if (restoreCrashHook != null) {
            restoreCrashHook.afterCleanupBeforeEphemeralReconcile(restoreId != null ? restoreId : "");
        }
        messagingService.reconcileOrphanedEphemeralKeys();
        if (reloadJwtKey) {
            if (restoreCrashHook != null) {
                restoreCrashHook.afterEphemeralReconcileBeforeJwtReload(restoreId != null ? restoreId : "");
            }
            jwtService.initializeOrReloadSigningKeyAfterRecovery();
        }
        if (beforeReadyAudit != null) {
            beforeReadyAudit.run();
        }
        if (allowMarkReady) {
            recoveryState.markReady();
        }
    }

    private void throwFailedLockedRecovery(Throwable primaryEx, Throwable secondaryEx, String reason) {
        recoveryState.markFailedRecovery(reason);
        ServiceUnavailableRecoveryException lockEx =
                new ServiceUnavailableRecoveryException("RECOVERY_FAILED_LOCKED", reason);
        if (secondaryEx != null) {
            lockEx.addSuppressed(secondaryEx);
        }
        if (primaryEx instanceof Error err) {
            if (secondaryEx != null) {
                err.addSuppressed(secondaryEx);
            }
            err.addSuppressed(lockEx);
            throw err;
        }
        if (lockEx.getCause() == null) {
            lockEx.initCause(primaryEx);
        }
        throw lockEx;
    }

    private void throwPreservingExistingLock(Throwable primaryEx, ServiceUnavailableRecoveryException recEx) {
        if (!recoveryState.isFailedRecoveryLocked()) {
            recoveryState.markFailedRecovery(recEx.getMessage());
        }
        if (primaryEx instanceof Error err) {
            err.addSuppressed(recEx);
            throw err;
        }
        if (recEx.getCause() == null) {
            recEx.initCause(primaryEx);
        }
        throw recEx;
    }

    private void rethrowOriginal(Throwable ex) {
        if (ex instanceof Error err) {
            throw err;
        }
        if (ex instanceof RuntimeException rt) {
            throw rt;
        }
        throw new IllegalStateException("Restore failed: " + ex.getMessage(), ex);
    }

    @SuppressWarnings("unchecked")
    private Map<String, Integer> extractBackedUpMaxVersionsByAlias(Map<String, Object> snapshot, int defaultPrimaryVersion) {
        Map<String, Integer> maxVersions = new LinkedHashMap<>();
        Object aliasMapObj = snapshot.get("aliasKeyVersions");
        if (aliasMapObj instanceof Map<?, ?> rawMap) {
            for (Map.Entry<?, ?> entry : rawMap.entrySet()) {
                if (entry.getKey() != null && entry.getValue() instanceof Number num) {
                    maxVersions.merge(String.valueOf(entry.getKey()), num.intValue(), Math::max);
                }
            }
        }
        if (maxVersions.isEmpty()) {
            maxVersions.put(KeyManagementService.DEFAULT_ALIAS, defaultPrimaryVersion);
            if (snapshot.get("resources") instanceof List<?> list) {
                for (Object item : list) {
                    if (item instanceof Map<?, ?> r) {
                        String alias = r.get("keyAlias") != null
                                ? String.valueOf(r.get("keyAlias"))
                                : KeyManagementService.DEFAULT_ALIAS;
                        if (r.get("activeKeyVersion") instanceof Number ver) {
                            maxVersions.merge(alias, ver.intValue(), Math::max);
                        }
                    }
                }
            }
        }
        return maxVersions;
    }

    private record VerifiedBackupArtifact(
            boolean valid,
            boolean missingAuthKey,
            String failureReason,
            byte[] rawKeystoreSnapshotBytes,
            Map<String, Object> snapshot
    ) {
        static VerifiedBackupArtifact ok(byte[] rawKeystoreSnapshotBytes, Map<String, Object> snapshot) {
            return new VerifiedBackupArtifact(true, false, null, rawKeystoreSnapshotBytes, snapshot);
        }

        static VerifiedBackupArtifact fail(boolean missingAuthKey, String reason) {
            return new VerifiedBackupArtifact(false, missingAuthKey, reason, null, null);
        }
    }

    private VerifiedBackupArtifact verifyCoupledBackup(
            BackupRecordEntity record,
            boolean requireDecryptableEntries,
            boolean validateTargetLiveDeks
    ) {
        String actualChecksum = HashUtil.sha256Hex(record.getPayloadSnapshotJson());
        if (!HashUtil.constantTimeEquals(record.getChecksumSha256(), actualChecksum)) {
            return VerifiedBackupArtifact.fail(false, "Payload SHA-256 checksum mismatch");
        }
        if (record.getHmacSha256() == null || record.getHmacSha256().isBlank()) {
            return VerifiedBackupArtifact.fail(false, "Missing DB snapshot HMAC");
        }
        if (!KeyBackupVerifier.isSupportedAuthMode(record.getAuthMode())
                || !KeyBackupVerifier.isValidAuthKeyId(record.getAuthKeyId())) {
            return VerifiedBackupArtifact.fail(false, "Unsupported or missing v2 authMode/authKeyId");
        }
        if (record.getKeystoreBackupFile() == null || record.getKeystoreBackupFile().isBlank()
                || record.getKeystoreBackupSha256() == null || record.getKeystoreBackupSha256().isBlank()) {
            return VerifiedBackupArtifact.fail(false, "Missing coupled encrypted keystore metadata");
        }

        // Reject unsafe backup filename paths
        String filename = record.getKeystoreBackupFile().trim();
        if (filename.contains("/") || filename.contains("\\") || filename.contains("..")) {
            return VerifiedBackupArtifact.fail(false, "Invalid keystore backup filename");
        }
        Path backupsDir = keyStore.getBackupsDirectory();
        Path ksBackupPath = backupsDir.resolve(filename).toAbsolutePath().normalize();
        if (!ksBackupPath.getParent().equals(backupsDir) || !Files.isRegularFile(ksBackupPath)) {
            return VerifiedBackupArtifact.fail(false, "Coupled encrypted keystore backup file missing: " + filename);
        }

        KeyBackupVerifier.DerivedBackupKey verifyKey = keyBackupVerifier
                .resolveVerificationKey(record.getAuthMode(), record.getAuthKeyId())
                .orElse(null);
        if (verifyKey == null) {
            return VerifiedBackupArtifact.fail(
                    true,
                    "Verification key unavailable for authMode=" + record.getAuthMode()
                            + ", authKeyId=" + record.getAuthKeyId()
            );
        }

        try (verifyKey) {
            String expectedDbHmac = keyBackupVerifier.computeSnapshotHmac(
                    verifyKey,
                    record.getBackupId(),
                    record.getKeyVersionNumber(),
                    record.getRevocationVersion(),
                    actualChecksum,
                    filename,
                    record.getKeystoreBackupSha256(),
                    record.getPayloadSnapshotJson()
            );
            if (!HashUtil.constantTimeEquals(record.getHmacSha256(), expectedDbHmac)) {
                return VerifiedBackupArtifact.fail(false, "DB snapshot HMAC verification failed");
            }

            Map<String, Object> envelope;
            try {
                envelope = objectMapper.readValue(Files.readString(ksBackupPath), new TypeReference<>() {});
            } catch (Exception ex) {
                return VerifiedBackupArtifact.fail(false, "Keystore backup envelope JSON unreadable");
            }

            if (!KeyBackupVerifier.KEYSTORE_BACKUP_FORMAT_V2.equals(envelope.get("formatVersion"))) {
                return VerifiedBackupArtifact.fail(false, "Unsupported keystore backup envelope format");
            }
            if (!record.getBackupId().equals(envelope.get("backupId"))) {
                return VerifiedBackupArtifact.fail(false, "Keystore backup envelope backupId mismatch");
            }
            if (!record.getAuthMode().equals(envelope.get("authMode"))
                    || !record.getAuthKeyId().equals(envelope.get("authKeyId"))) {
                return VerifiedBackupArtifact.fail(false, "Keystore backup envelope authMode/authKeyId mismatch");
            }
            if (!HashUtil.constantTimeEquals(actualChecksum, asString(envelope.get("payloadChecksumSha256")))) {
                return VerifiedBackupArtifact.fail(false, "Keystore backup payload coupling checksum mismatch");
            }

            String ksContentB64 = asString(envelope.get("keystoreContentB64"));
            String envKsSha256 = asString(envelope.get("keystoreSha256"));
            String envHmac = asString(envelope.get("envelopeHmacSha256"));
            if (ksContentB64 == null || envKsSha256 == null || envHmac == null) {
                return VerifiedBackupArtifact.fail(false, "Incomplete keystore backup envelope fields");
            }

            byte[] rawKsBytes;
            try {
                rawKsBytes = Base64.getDecoder().decode(ksContentB64);
            } catch (IllegalArgumentException ex) {
                return VerifiedBackupArtifact.fail(false, "Invalid Base64 in keystore backup content");
            }

            String computedKsSha256 = HashUtil.sha256Hex(rawKsBytes);
            if (!HashUtil.constantTimeEquals(record.getKeystoreBackupSha256(), envKsSha256)
                    || !HashUtil.constantTimeEquals(record.getKeystoreBackupSha256(), computedKsSha256)) {
                return VerifiedBackupArtifact.fail(false, "Encrypted keystore snapshot SHA-256 mismatch");
            }

            String expectedEnvHmac = keyBackupVerifier.computeKeystoreEnvelopeHmac(
                    verifyKey,
                    record.getBackupId(),
                    actualChecksum,
                    computedKsSha256,
                    ksContentB64
            );
            if (!HashUtil.constantTimeEquals(envHmac, expectedEnvHmac)) {
                return VerifiedBackupArtifact.fail(false, "Keystore backup envelope HMAC verification failed");
            }

            Map<String, Object> snapshot;
            try {
                snapshot = objectMapper.readValue(record.getPayloadSnapshotJson(), new TypeReference<>() {});
            } catch (Exception ex) {
                return VerifiedBackupArtifact.fail(false, "Verified backup snapshot JSON is unreadable");
            }

            String itemValidationFailure = verifyBackupItemsIntegrity(record, snapshot);
            if (itemValidationFailure != null) {
                return VerifiedBackupArtifact.fail(false, itemValidationFailure);
            }

            if (requireDecryptableEntries) {
                try {
                    validateSnapshotKeystoreAndPayloads(record, snapshot, rawKsBytes, validateTargetLiveDeks);
                } catch (RuntimeException ex) {
                    return VerifiedBackupArtifact.fail(false, ex.getMessage());
                }
            }

            return VerifiedBackupArtifact.ok(rawKsBytes, snapshot);
        }
    }

    @SuppressWarnings("unchecked")
    private String verifyBackupItemsIntegrity(BackupRecordEntity record, Map<String, Object> snapshot) {
        List<Map<String, Object>> devices = snapshot.get("devices") instanceof List<?> list
                ? (List<Map<String, Object>>) list
                : List.of();
        List<Map<String, Object>> resources = snapshot.get("resources") instanceof List<?> list
                ? (List<Map<String, Object>>) list
                : List.of();

        Map<String, String> expectedItems = new LinkedHashMap<>();
        for (Map<String, Object> d : devices) {
            String uid = asString(d.get("deviceUid"));
            if (uid == null || uid.isBlank()) {
                return "Snapshot contains device entry missing deviceUid";
            }
            String key = "DEVICE_STATE|" + uid;
            if (expectedItems.containsKey(key)) {
                return "Snapshot contains duplicate deviceUid: " + uid;
            }
            expectedItems.put(key, CanonicalJsonUtil.toCanonicalJson(d));
        }
        for (Map<String, Object> r : resources) {
            String resourceKey = asString(r.get("resourceKey"));
            if (resourceKey == null || resourceKey.isBlank()) {
                return "Snapshot contains resource entry missing resourceKey";
            }
            String key = "RESOURCE_CIPHERTEXT|" + resourceKey;
            if (expectedItems.containsKey(key)) {
                return "Snapshot contains duplicate resourceKey: " + resourceKey;
            }
            expectedItems.put(key, CanonicalJsonUtil.toCanonicalJson(r));
        }

        if (record.getItemCount() != expectedItems.size()) {
            return "Backup itemCount mismatch: expected " + expectedItems.size() + ", recorded " + record.getItemCount();
        }

        List<BackupItemEntity> persistedItems = backupItemRepository.findByBackupRecordId(record.getId());
        if (persistedItems.size() != expectedItems.size()) {
            return "Backup items count mismatch: expected " + expectedItems.size() + ", found " + persistedItems.size();
        }

        Set<String> seenKeys = new HashSet<>();
        for (BackupItemEntity item : persistedItems) {
            if (item.getItemType() == null || item.getItemKey() == null
                    || item.getItemChecksumSha256() == null || item.getSerializedDataJson() == null) {
                return "Backup item contains missing metadata or payload fields";
            }
            String compositeKey = item.getItemType() + "|" + item.getItemKey();
            if (!seenKeys.add(compositeKey)) {
                return "Duplicate backup item detected: " + compositeKey;
            }
            String expectedJson = expectedItems.get(compositeKey);
            if (expectedJson == null) {
                return "Unexpected or unrecognized backup item: " + compositeKey;
            }
            String computedSha = HashUtil.sha256Hex(item.getSerializedDataJson());
            if (!HashUtil.constantTimeEquals(item.getItemChecksumSha256(), computedSha)) {
                return "Backup item SHA-256 checksum mismatch for " + compositeKey;
            }
            if (!expectedJson.equals(item.getSerializedDataJson())) {
                return "Backup item payload mismatch against authenticated snapshot for " + compositeKey;
            }
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    private void validateSnapshotKeystoreAndPayloads(
            BackupRecordEntity record,
            Map<String, Object> snapshot,
            byte[] rawKsBytes,
            boolean validateTargetLiveDeks
    ) {
        List<Map<String, Object>> snapDevices = snapshot.get("devices") instanceof List<?> list
                ? (List<Map<String, Object>>) list
                : List.of();
        List<Map<String, Object>> snapResources = snapshot.get("resources") instanceof List<?> list
                ? (List<Map<String, Object>>) list
                : List.of();

        List<KeyVersionEntity> allKeyVersions = keyVersionRepository.findAll();
        Map<String, KeyVersionEntity> kvByAliasVer = new LinkedHashMap<>();
        Map<String, KeyVersionEntity> committedByAlias = new LinkedHashMap<>();
        Map<String, KeyVersionEntity> dekIdToKv = new LinkedHashMap<>();
        Map<String, KeyVersionEntity> kemPrivIdToKv = new LinkedHashMap<>();

        for (KeyVersionEntity kv : allKeyVersions) {
            kvByAliasVer.put(kv.getKeyAlias() + "|" + kv.getVersionNumber(), kv);
            if ("COMMITTED".equals(kv.getStatus())) {
                committedByAlias.merge(kv.getKeyAlias(), kv,
                        (a, b) -> a.getVersionNumber() >= b.getVersionNumber() ? a : b);
            }
            dekIdToKv.put(KeyManagementService.dekSecretId(kv.getKeyAlias(), kv.getVersionNumber()), kv);
            if (KeyManagementService.DEFAULT_ALIAS.equals(kv.getKeyAlias())) {
                dekIdToKv.put("key-v" + kv.getVersionNumber() + "-dek", kv);
            }
            kemPrivIdToKv.put(KeyManagementService.kemPrivSecretId(kv.getKeyAlias(), kv.getVersionNumber()), kv);
        }

        Map<String, com.trustguard.entity.DeviceEntity> snapDevicesByUid = new LinkedHashMap<>();
        for (Map<String, Object> sd : snapDevices) {
            String uid = asString(sd.get("deviceUid"));
            if (uid == null || uid.isBlank()) {
                throw new IllegalStateException("Backup device snapshot missing deviceUid");
            }
            com.trustguard.entity.DeviceEntity dev = deviceRepository.findByDeviceUid(uid)
                    .orElseThrow(() -> new IllegalStateException("Device in backup does not exist in directory: " + uid));
            String snapFp = asString(sd.get("publicKeyFingerprint"));
            if (snapFp != null && !snapFp.equals(dev.getPublicKeyFingerprint())) {
                throw new IllegalStateException("Device public key fingerprint mismatch for " + uid);
            }
            snapDevicesByUid.put(uid, dev);
        }

        keyStore.withDecryptedSnapshotEntries(rawKsBytes, decryptedEntries -> {
            // 1. Validate required committed key entries for the snapshot's primary key version
            KeyVersionEntity snapshotCommittedKv = kvByAliasVer.get(
                    KeyManagementService.DEFAULT_ALIAS + "|" + record.getKeyVersionNumber());
            if (snapshotCommittedKv == null) {
                throw new IllegalStateException(
                        "Missing DB KeyVersionEntity for backup committed version "
                                + KeyManagementService.DEFAULT_ALIAS + ":v" + record.getKeyVersionNumber());
            }
            if (resolveSnapshotDekBytes(decryptedEntries, snapshotCommittedKv) == null) {
                throw new IllegalStateException(
                        "Missing required DEK in backup keystore for "
                                + snapshotCommittedKv.getKeyAlias() + ":v" + snapshotCommittedKv.getVersionNumber());
            }
            if (!decryptedEntries.containsKey(KeyManagementService.kemPrivSecretId(
                    snapshotCommittedKv.getKeyAlias(), snapshotCommittedKv.getVersionNumber()))) {
                throw new IllegalStateException(
                        "Missing required ML-KEM private key in backup keystore for "
                                + snapshotCommittedKv.getKeyAlias() + ":v" + snapshotCommittedKv.getVersionNumber());
            }

            // 2. Validate required device private keys for every backed-up device
            for (String uid : snapDevicesByUid.keySet()) {
                if (!decryptedEntries.containsKey(uid + "-kem-priv") || !decryptedEntries.containsKey(uid + "-dsa-priv")) {
                    throw new IllegalStateException("Missing required device ML-KEM/ML-DSA private keys for " + uid);
                }
            }

            // 3. Parse & cryptographically verify every key-* and dev-* private key included in the backup keystore
            for (Map.Entry<String, byte[]> entry : decryptedEntries.entrySet()) {
                String keyId = entry.getKey();
                byte[] privBytes = entry.getValue();
                if (keyId.startsWith("key-")) {
                    KeyVersionEntity dekKv = dekIdToKv.get(keyId);
                    if (dekKv != null) {
                        if (privBytes.length != 32) {
                            throw new IllegalStateException("Invalid AES-256 DEK byte length for " + keyId);
                        }
                        continue;
                    }
                    KeyVersionEntity kemKv = kemPrivIdToKv.get(keyId);
                    if (kemKv == null) {
                        throw new IllegalStateException("Backup keystore contains unmapped key entry: " + keyId);
                    }
                    byte[] pubBytes = Base64.getDecoder().decode(kemKv.getPublicKeyB64());
                    cryptoService.validateMlKem768KeyPair(pubBytes, privBytes);
                } else if (keyId.startsWith("dev-")) {
                    if (keyId.endsWith("-kem-priv")) {
                        String uid = keyId.substring(0, keyId.length() - "-kem-priv".length());
                        com.trustguard.entity.DeviceEntity dev = snapDevicesByUid.get(uid);
                        if (dev == null) {
                            throw new IllegalStateException("Backup keystore contains unmapped device KEM key: " + keyId);
                        }
                        byte[] kemPub = Base64.getDecoder().decode(dev.getPublicKeyB64());
                        cryptoService.validateMlKem768KeyPair(kemPub, privBytes);
                    } else if (keyId.endsWith("-dsa-priv")) {
                        String uid = keyId.substring(0, keyId.length() - "-dsa-priv".length());
                        com.trustguard.entity.DeviceEntity dev = snapDevicesByUid.get(uid);
                        if (dev == null) {
                            throw new IllegalStateException("Backup keystore contains unmapped device DSA key: " + keyId);
                        }
                        byte[] dsaPub = Base64.getDecoder().decode(dev.getSigningPublicKeyB64());
                        cryptoService.validateMlDsa65KeyPair(dsaPub, privBytes);
                    } else {
                        throw new IllegalStateException("Unsupported device key entry format in backup keystore: " + keyId);
                    }
                }
            }

            // 4. Validate every resource snapshot ciphertext decrypts with its corresponding backup DEK (same-version & upgrades)
            for (Map<String, Object> sr : snapResources) {
                String resourceKey = asString(sr.get("resourceKey"));
                String snapCt = asString(sr.get("contentCiphertextB64"));
                String snapIv = asString(sr.get("contentIvB64"));
                String snapAad = asString(sr.get("contentAad"));
                if (resourceKey == null || snapCt == null || snapIv == null || snapAad == null
                        || !(sr.get("activeKeyVersion") instanceof Number snapVerNum)) {
                    throw new IllegalStateException("Incomplete resource snapshot metadata for " + resourceKey);
                }
                String snapAlias = sr.get("keyAlias") != null
                        ? String.valueOf(sr.get("keyAlias"))
                        : KeyManagementService.DEFAULT_ALIAS;
                int ver = snapVerNum.intValue();
                KeyVersionEntity snapKv = kvByAliasVer.get(snapAlias + "|" + ver);
                if (snapKv == null) {
                    throw new IllegalStateException(
                            "Missing DB KeyVersionEntity for snapshot resource " + resourceKey
                                    + " (" + snapAlias + ":v" + ver + ")");
                }
                byte[] snapDek = resolveSnapshotDekBytes(decryptedEntries, snapKv);
                if (snapDek == null) {
                    throw new IllegalStateException(
                            "Missing required resource DEK in backup keystore for "
                                    + resourceKey + " (" + snapAlias + ":v" + ver + ")");
                }
                // Verify authenticated decryption under exact snapshot DEK, IV, and AAD before mutating live state
                cryptoService.decryptAes256Gcm(snapDek, snapIv, snapCt, snapAad);

                if (validateTargetLiveDeks) {
                    KeyVersionEntity targetKey = committedByAlias.getOrDefault(snapAlias, snapKv);
                    ResourceEntity existing = resourceRepository.findByResourceKey(resourceKey).orElse(null);
                    if (existing != null && existing.getActiveKeyVersion() != null
                            && snapAlias.equals(existing.getActiveKeyVersion().getKeyAlias())
                            && existing.getActiveKeyVersion().getVersionNumber() > targetKey.getVersionNumber()) {
                        targetKey = existing.getActiveKeyVersion();
                    }
                    if (targetKey.getVersionNumber() < snapKv.getVersionNumber()) {
                        targetKey = snapKv;
                    }
                    if (!targetKey.getId().equals(snapKv.getId()) && resolveSnapshotDekBytes(decryptedEntries, targetKey) == null) {
                        byte[] liveTargetDek = keyManagementService.loadDek(targetKey);
                        try {
                            if (liveTargetDek.length != 32) {
                                throw new IllegalStateException("Invalid target live DEK byte length for "
                                        + targetKey.getKeyAlias() + ":v" + targetKey.getVersionNumber());
                            }
                        } finally {
                            cryptoService.zeroize(liveTargetDek);
                        }
                    }
                }
            }
        });
    }

    private byte[] resolveSnapshotDekBytes(Map<String, byte[]> decryptedEntries, KeyVersionEntity kv) {
        byte[] dek = decryptedEntries.get(KeyManagementService.dekSecretId(kv.getKeyAlias(), kv.getVersionNumber()));
        if (dek == null && KeyManagementService.DEFAULT_ALIAS.equals(kv.getKeyAlias())) {
            dek = decryptedEntries.get("key-v" + kv.getVersionNumber() + "-dek");
        }
        return dek;
    }

    private String asString(Object obj) {
        return obj != null ? String.valueOf(obj) : null;
    }

    private void restoreResourceSnapshot(Map<String, Object> sr, int fallbackKeyVer, Instant now) {
        String resourceKey = sr.get("resourceKey") != null ? String.valueOf(sr.get("resourceKey")) : null;
        String snapCt = sr.get("contentCiphertextB64") != null ? String.valueOf(sr.get("contentCiphertextB64")) : null;
        String snapIv = sr.get("contentIvB64") != null ? String.valueOf(sr.get("contentIvB64")) : null;
        String snapAad = sr.get("contentAad") != null ? String.valueOf(sr.get("contentAad")) : null;
        if (resourceKey == null || snapCt == null || snapIv == null || snapAad == null) {
            return;
        }

        String snapAlias = sr.get("keyAlias") != null
                ? String.valueOf(sr.get("keyAlias"))
                : KeyManagementService.DEFAULT_ALIAS;
        int snapKeyVerNum = (sr.get("activeKeyVersion") instanceof Number n) ? n.intValue() : fallbackKeyVer;

        KeyVersionEntity snapKeyEntity = keyVersionRepository
                .findByKeyAliasAndVersionNumber(snapAlias, snapKeyVerNum)
                .orElseThrow(() -> new IntegrityViolationException(
                        "BACKUP_KEY_VERSION_MISSING",
                        "Cannot restore resource " + resourceKey + ": missing key version " + snapAlias + ":v" + snapKeyVerNum
                ));

        ResourceEntity existing = resourceRepository.findByResourceKey(resourceKey).orElse(null);
        KeyVersionEntity currentCommittedForAlias = keyVersionRepository
                .findFirstByKeyAliasAndStatusOrderByVersionNumberDesc(snapAlias, "COMMITTED")
                .orElse(null);

        KeyVersionEntity targetKey = snapKeyEntity;
        if (currentCommittedForAlias != null && currentCommittedForAlias.getVersionNumber() > targetKey.getVersionNumber()) {
            targetKey = currentCommittedForAlias;
        }
        if (existing != null && existing.getActiveKeyVersion() != null
                && snapAlias.equals(existing.getActiveKeyVersion().getKeyAlias())
                && existing.getActiveKeyVersion().getVersionNumber() > targetKey.getVersionNumber()) {
            targetKey = existing.getActiveKeyVersion();
        }

        String finalCt = snapCt;
        String finalIv = snapIv;
        if (!targetKey.getId().equals(snapKeyEntity.getId())) {
            byte[] oldDek = keyManagementService.loadDek(snapKeyEntity);
            byte[] newDek = keyManagementService.loadDek(targetKey);
            try {
                String plaintext = cryptoService.decryptAes256Gcm(oldDek, snapIv, snapCt, snapAad);
                PostQuantumCryptoService.AesGcmPayload rewrapped = cryptoService.encryptAes256Gcm(newDek, plaintext, snapAad);
                finalCt = rewrapped.ciphertextB64();
                finalIv = rewrapped.ivB64();
            } finally {
                cryptoService.zeroize(oldDek, newDek);
            }
        }

        ResourceEntity entity = existing;
        if (entity == null) {
            String ownerUsername = sr.get("ownerUsername") != null ? String.valueOf(sr.get("ownerUsername")) : null;
            if (ownerUsername == null) {
                return;
            }
            UserEntity owner = userRepository.findByUsername(ownerUsername).orElse(null);
            if (owner == null) {
                return;
            }
            entity = new ResourceEntity();
            entity.setResourceKey(resourceKey);
            entity.setOwner(owner);
            entity.setCreatedAt(now);
        }

        if (sr.get("title") != null) {
            entity.setTitle(String.valueOf(sr.get("title")));
        }
        if (sr.get("allowedServices") != null) {
            entity.setAllowedServices(String.valueOf(sr.get("allowedServices")));
        }
        if (sr.get("classification") != null) {
            entity.setClassification(String.valueOf(sr.get("classification")));
        }
        entity.setContentCiphertextB64(finalCt);
        entity.setContentIvB64(finalIv);
        entity.setContentAad(snapAad);
        entity.setActiveKeyVersion(targetKey);
        entity.setUpdatedAt(now);
        resourceRepository.save(entity);
    }

    private BackupResponse toDto(BackupRecordEntity b, String message) {
        return new BackupResponse(
                b.getBackupId(),
                b.getCreatedBy(),
                b.getKeyVersionNumber(),
                b.getRevocationVersion(),
                b.getChecksumSha256(),
                b.getVerificationStatus(),
                b.getRestoreStatus(),
                b.getItemCount(),
                b.getCreatedAt(),
                b.getVerifiedAt(),
                b.getRestoredAt(),
                message,
                b.getAuthMode(),
                b.getAuthKeyId(),
                b.getKeystoreBackupFile(),
                b.getKeystoreBackupSha256()
        );
    }

    private String currentActorOrSystem() {
        try {
            return SecurityUtils.currentUsername();
        } catch (Exception ex) {
            return "system";
        }
    }
}
