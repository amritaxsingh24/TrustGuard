package com.trustguard;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustguard.audit.AuditLogService;
import com.trustguard.crypto.PostQuantumCryptoService;
import com.trustguard.crypto.ProtectedKeyStore;
import com.trustguard.dto.AccessCheckRequest;
import com.trustguard.dto.AccessCheckResponse;
import com.trustguard.dto.BackupResponse;
import com.trustguard.dto.DeviceEnrolRequest;
import com.trustguard.dto.DeviceResponse;
import com.trustguard.dto.KeyVersionResponse;
import com.trustguard.dto.ReceiveMessageRequest;
import com.trustguard.dto.SecureMessageResponse;
import com.trustguard.dto.SendMessageRequest;
import com.trustguard.entity.BackupItemEntity;
import com.trustguard.entity.BackupRecordEntity;
import com.trustguard.entity.DeviceEntity;
import com.trustguard.entity.KeyVersionEntity;
import com.trustguard.entity.ResourceEntity;
import com.trustguard.entity.RestoreCommitMarkerEntity;
import com.trustguard.entity.SessionRecordEntity;
import com.trustguard.entity.UserEntity;
import com.trustguard.exception.IntegrityViolationException;
import com.trustguard.exception.ResourceNotFoundException;
import com.trustguard.exception.ServiceUnavailableRecoveryException;
import com.trustguard.messaging.SecureMessagingService;
import com.trustguard.recovery.BackupRecoveryService;
import com.trustguard.recovery.FileDurabilityUtil;
import com.trustguard.recovery.KeyBackupVerifier;
import com.trustguard.recovery.RestoreJournalManager;
import com.trustguard.recovery.StartupRecoveryState;
import com.trustguard.repository.AuditLogRepository;
import com.trustguard.repository.BackupItemRepository;
import com.trustguard.repository.BackupRecordRepository;
import com.trustguard.repository.DeviceRepository;
import com.trustguard.repository.KeyVersionRepository;
import com.trustguard.repository.ResourceRepository;
import com.trustguard.repository.RestoreCommitMarkerRepository;
import com.trustguard.repository.RevocationRepository;
import com.trustguard.repository.SecureMessageRepository;
import com.trustguard.repository.SessionRecordRepository;
import com.trustguard.repository.SimulatedNodeRepository;
import com.trustguard.repository.UserRepository;
import com.trustguard.security.JwtService;
import com.trustguard.service.AccessControlService;
import com.trustguard.service.DeviceService;
import com.trustguard.service.KeyManagementService;
import com.trustguard.service.SessionService;
import com.trustguard.util.CanonicalJsonUtil;
import com.trustguard.util.HashUtil;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.test.context.TestSecurityContextHolder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class IssueFBackupRecoveryRegressionTests {

    @TempDir
    Path tempDir;

    @Test
    void keyBackupVerifierEnforcesExplicitEncoding128BitAuthKeyIdRotationAndAntiDowngrade() {
        MockEnvironment localEnv = new MockEnvironment();
        localEnv.setActiveProfiles("local");
        Path ksPath = tempDir.resolve("verifier-ks.json");
        ProtectedKeyStore ks = new ProtectedKeyStore(ksPath.toString(), localEnv, "");
        ks.init();

        byte[] rawSecretA = "ExternalBackupSecret-Alpha-32Bytes!!".getBytes(StandardCharsets.UTF_8);
        byte[] rawSecretB = "ExternalBackupSecret-Bravo-32Bytes!!".getBytes(StandardCharsets.UTF_8);
        String b64A = Base64.getEncoder().encodeToString(rawSecretA);
        String hexA = HexFormat.of().formatHex(rawSecretA);
        String utf8A = new String(rawSecretA, StandardCharsets.UTF_8);
        String b64B = Base64.getEncoder().encodeToString(rawSecretB);

        // Reject ambiguous unprefixed or malformed verify-keys specs
        assertThrows(IllegalStateException.class,
                () -> new KeyBackupVerifier(ks, b64A, "").validateConfiguration());
        assertThrows(IllegalStateException.class,
                () -> new KeyBackupVerifier(ks, "utf8:short", "").validateConfiguration());
        assertThrows(IllegalStateException.class,
                () -> new KeyBackupVerifier(ks, "", "badmode:b64:" + b64A).validateConfiguration());
        assertThrows(IllegalStateException.class,
                () -> new KeyBackupVerifier(ks, "", "external:" + b64A).validateConfiguration());

        // Same IKM encoded via b64, hex, or utf8 yields identical 128-bit authKeyId and key material
        KeyBackupVerifier verifierB64 = new KeyBackupVerifier(ks, "b64:" + b64A, "");
        KeyBackupVerifier verifierHex = new KeyBackupVerifier(ks, "hex:" + hexA, "");
        KeyBackupVerifier verifierUtf8 = new KeyBackupVerifier(ks, "utf8:" + utf8A, "");
        try (var kB64 = verifierB64.activeSigningKey();
             var kHex = verifierHex.activeSigningKey();
             var kUtf8 = verifierUtf8.activeSigningKey()) {
            assertEquals(KeyBackupVerifier.AUTH_MODE_EXTERNAL_V2, kB64.authMode());
            assertEquals(32, kB64.authKeyId().length());
            assertEquals(kB64.authKeyId(), kHex.authKeyId());
            assertEquals(kB64.authKeyId(), kUtf8.authKeyId());
            assertArrayEquals(kB64.key32(), kHex.key32());

            // Root mode with same raw secret produces distinct HKDF domain key & authKeyId
            KeyBackupVerifier rootFallback = new KeyBackupVerifier(ks, "", "");
            try (var kRoot = rootFallback.activeSigningKey()) {
                assertEquals(KeyBackupVerifier.AUTH_MODE_ROOT_V2, kRoot.authMode());
                assertEquals(32, kRoot.authKeyId().length());
                assertNotEquals(kRoot.authKeyId(), kB64.authKeyId());
            }

            // Rotated active key K2 + wrong-mode verify key (root:b64:A) must NOT verify an external backup created by K1
            KeyBackupVerifier wrongModeRotated = new KeyBackupVerifier(ks, "b64:" + b64B, "root:b64:" + b64A);
            assertTrue(wrongModeRotated.resolveVerificationKey(KeyBackupVerifier.AUTH_MODE_EXTERNAL_V2, kB64.authKeyId()).isEmpty());

            // Wrong authKeyId rejected before MAC computation
            assertTrue(verifierB64.resolveVerificationKey(KeyBackupVerifier.AUTH_MODE_EXTERNAL_V2, "0".repeat(32)).isEmpty());
            // Anti-downgrade: unsupported legacy authMode rejected immediately
            assertTrue(verifierB64.resolveVerificationKey("legacy-sha256", kB64.authKeyId()).isEmpty());

            // Exact matching external verify key resolves K1 cleanly while active signing continues using K2 only
            KeyBackupVerifier properRotated = new KeyBackupVerifier(ks, "b64:" + b64B, "external:b64:" + b64A);
            try (var signingUnderRotated = properRotated.activeSigningKey();
                 var resolvedRetired = properRotated.resolveVerificationKey(KeyBackupVerifier.AUTH_MODE_EXTERNAL_V2, kB64.authKeyId()).orElseThrow()) {
                assertNotEquals(kB64.authKeyId(), signingUnderRotated.authKeyId());
                assertArrayEquals(kB64.key32(), resolvedRetired.key32());
            }
        }
    }

    @Test
    void coupledBackupRestoresMissingKeystoreWithRotatedVerifyKeyPreservingRevokedDevicesNewerKeysAndForwardSecrecy() throws Exception {
        String dbUrl = "jdbc:h2:file:" + tempDir.resolve("coupled-db").toAbsolutePath() + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE";
        Path ksPath = tempDir.resolve("coupled-ks.json").toAbsolutePath();

        String secretA = "b64:" + Base64.getEncoder().encodeToString("BackupAuthKey-Gen1-32BytesMinimum!".getBytes(StandardCharsets.UTF_8));
        String secretB = "b64:" + Base64.getEncoder().encodeToString("BackupAuthKey-Gen2-32BytesMinimum!".getBytes(StandardCharsets.UTF_8));

        String backupId;
        String authKeyIdGen1;
        String deliveredMsgId = "coupled-deliv-" + UUID.randomUUID().toString().substring(0, 6);
        String activePendingMsgId = "coupled-pend-" + UUID.randomUUID().toString().substring(0, 6);
        long bobDeviceId;

        String[] gen1Args = buildArgs(dbUrl, ksPath.toString(), secretA, "");
        try (ConfigurableApplicationContext ctx1 = SpringApplication.run(TrustGuardApplication.class, gen1Args)) {
            asAdmin();
            BackupRecoveryService backupService = ctx1.getBean(BackupRecoveryService.class);
            DeviceService deviceService = ctx1.getBean(DeviceService.class);
            SecureMessagingService msgService = ctx1.getBean(SecureMessagingService.class);
            DeviceRepository deviceRepo = ctx1.getBean(DeviceRepository.class);
            ProtectedKeyStore ks1 = ctx1.getBean(ProtectedKeyStore.class);
            KeyManagementService keyService = ctx1.getBean(KeyManagementService.class);
            ObjectMapper mapper = ctx1.getBean(ObjectMapper.class);

            long aliceDevId = deviceRepo.findFirstByOwnerUsernameAndStatusOrderByEnrolledAtDesc("alice", "ACTIVE").orElseThrow().getId();
            bobDeviceId = deviceRepo.findFirstByOwnerUsernameAndStatusOrderByEnrolledAtDesc("bob", "ACTIVE").orElseThrow().getId();

            // Send + deliver one message BEFORE backup -> ephemeral key erased; send one pending message -> kept in live keystore
            asUser("alice");
            msgService.sendMessage(new SendMessageRequest("bob", aliceDevId, bobDeviceId, "Old delivered secret", deliveredMsgId, false, false));
            msgService.sendMessage(new SendMessageRequest("bob", aliceDevId, bobDeviceId, "Inflight active secret", activePendingMsgId, false, false));
            asUser("bob");
            msgService.receiveMessage(deliveredMsgId, new ReceiveMessageRequest("bob", null));

            asAdmin();
            BackupResponse created = backupService.createBackup();
            backupId = created.backupId();
            authKeyIdGen1 = created.authKeyId();
            assertEquals(KeyBackupVerifier.AUTH_MODE_EXTERNAL_V2, created.authMode());
            assertNotNull(created.keystoreBackupFile());
            assertNotNull(created.keystoreBackupSha256());

            // .keystore.enc must NOT contain any eph-* ephemeral private keys (forward secrecy)
            Path encBakPath = ks1.getBackupsDirectory().resolve(created.keystoreBackupFile());
            JsonNode envelope = mapper.readTree(Files.readString(encBakPath));
            String ksJson = new String(Base64.getDecoder().decode(envelope.get("keystoreContentB64").asText()), StandardCharsets.UTF_8);
            assertFalse(ksJson.contains("eph-"));

            // Now revoke Bob's device, rotate key v1 -> v2, and corrupt DB resource + delete v1 key in live keystore
            deviceService.revokeDevice(bobDeviceId, "Post-backup compromise");
            KeyVersionResponse v2Prep = keyService.prepareKey("trustguard-data-key", 0);
            keyService.acknowledgeKey(v2Prep.id(), null);
            KeyVersionResponse v2Commit = keyService.commitKey(v2Prep.id());
            assertEquals(2, v2Commit.versionNumber());

            assertTrue(ks1.eraseIfPresent(KeyManagementService.dekSecretId("trustguard-data-key", 1)));
            ResourceRepository resRepo = ctx1.getBean(ResourceRepository.class);
            ResourceEntity aliceRes = resRepo.findByResourceKey("brief-alice").orElseThrow();
            aliceRes.setContentCiphertextB64(Base64.getEncoder().encodeToString("corrupt".getBytes(StandardCharsets.UTF_8)));
            resRepo.saveAndFlush(aliceRes);
        } finally {
            SecurityContextHolder.clearContext();
        }

        // Reboot with rotated external backup auth key (Gen2) + retired Gen1 verify key configured
        String[] gen2Args = buildArgs(dbUrl, ksPath.toString(), secretB, "external:" + secretA);
        try (ConfigurableApplicationContext ctx2 = SpringApplication.run(TrustGuardApplication.class, gen2Args)) {
            asAdmin();
            BackupRecoveryService backupService2 = ctx2.getBean(BackupRecoveryService.class);
            ProtectedKeyStore ks2 = ctx2.getBean(ProtectedKeyStore.class);
            DeviceRepository deviceRepo2 = ctx2.getBean(DeviceRepository.class);
            AuditLogService auditService2 = ctx2.getBean(AuditLogService.class);

            // Corrupting envelope or swapping another backup's envelope must reject cleanly without mutating live keys
            BackupResponse gen2Backup = backupService2.createBackup();
            assertNotEquals(authKeyIdGen1, gen2Backup.authKeyId());
            Path gen2Enc = ks2.getBackupsDirectory().resolve(gen2Backup.keystoreBackupFile());
            byte[] originalGen2Env = Files.readAllBytes(gen2Enc);
            try {
                Path gen1Enc = ks2.getBackupsDirectory().resolve(backupId + ".keystore.enc");
                Files.write(gen2Enc, Files.readAllBytes(gen1Enc));
                assertThrows(com.trustguard.exception.IntegrityViolationException.class,
                        () -> backupService2.restoreBackup(gen2Backup.backupId()));
            } finally {
                Files.write(gen2Enc, originalGen2Env);
            }

            // Now delete live keystore.json completely before verify & restore of Gen1 backup -> must succeed via Gen1 verify key!
            Files.deleteIfExists(ksPath);
            BackupResponse verified = backupService2.verifyBackup(backupId);
            assertEquals("VERIFIED", verified.verificationStatus());

            BackupResponse restored = backupService2.restoreBackup(backupId);
            assertEquals("RESTORED", restored.restoreStatus());

            // 1. Live keystore recovered v1, preserved v2, preserved unexpired pending message key, never recreated delivered ephemeral key
            assertTrue(ks2.contains(KeyManagementService.dekSecretId("trustguard-data-key", 1)));
            assertTrue(ks2.contains(KeyManagementService.dekSecretId("trustguard-data-key", 2)));
            assertTrue(ks2.contains("eph-" + activePendingMsgId + "-priv"));
            assertFalse(ks2.contains("eph-" + deliveredMsgId + "-priv"));

            // 2. Revoked device status preserved monotonically (never un-revoked by older backup)
            DeviceEntity bobDevAfter = deviceRepo2.findById(bobDeviceId).orElseThrow();
            assertEquals("REVOKED", bobDevAfter.getStatus());

            // 3. Alice's resource decrypts cleanly using higher key version v2
            asUser("alice");
            AccessCheckResponse access = ctx2.getBean(AccessControlService.class).checkAccess(new AccessCheckRequest(
                    null, false, null, "portal", "vault", "brief-alice", "read",
                    "node-alpha", null, false, null, null, "issuef-coupled-read"
            ));
            assertEquals("ALLOW", access.decision());
            assertEquals(2, access.keyVersionUsed());
            assertTrue(access.body().contains("Synthetic Brief Body"));
            assertTrue(auditService2.verifyChainReadOnly().valid());
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    @Test
    void crashJournalRollsBackBeforeDbCommitRollsForwardAfterDbCommitAndFailsClosedOnCorruptPre() throws Exception {
        String dbUrl = "jdbc:h2:file:" + tempDir.resolve("journal-db").toAbsolutePath() + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE";
        Path ksPath = tempDir.resolve("journal-ks.json").toAbsolutePath();

        String[] args = buildArgs(dbUrl, ksPath.toString(), "", "");
        String backupId;
        String preRollbackSha;
        String postMarkerKeyId = "journal-precrash-sentinel";
        String restoreIdRollback;
        String restoreIdForward;

        // Stage 1: Boot, create backup, add sentinel key (not in backup) so pre != staged, then interrupt BEFORE DB commit
        try (ConfigurableApplicationContext ctx1 = SpringApplication.run(TrustGuardApplication.class, args)) {
            asAdmin();
            BackupRecoveryService backupService = ctx1.getBean(BackupRecoveryService.class);
            ProtectedKeyStore ks = ctx1.getBean(ProtectedKeyStore.class);
            RestoreJournalManager journalMgr = ctx1.getBean(RestoreJournalManager.class);

            backupId = backupService.createBackup().backupId();
            ks.storeSecret(postMarkerKeyId, "sentinel-key-after-backup".getBytes(StandardCharsets.UTF_8));
            preRollbackSha = FileDurabilityUtil.sha256Hex(ksPath);

            // Drop leftover temp file to prove startup ignores *.tmp
            Files.createDirectories(ks.getRecoveryDirectory());
            Files.writeString(ks.getRecoveryDirectory().resolve("leftover.journal.tmp"), "{torn-temp-json");

            final String[] capturedId = new String[1];
            backupService.setRestoreCrashHook(new BackupRecoveryService.RestoreCrashHook() {
                @Override
                public void afterKeystorePublishBeforeDbCommit(String restoreId) {
                    capturedId[0] = restoreId;
                    throw new SimulatedProcessCrashError();
                }
            });
            try {
                assertThrows(SimulatedProcessCrashError.class, () -> backupService.restoreBackup(backupId));
            } finally {
                backupService.setRestoreCrashHook(null);
            }
            restoreIdRollback = capturedId[0];
            assertNotNull(restoreIdRollback);
            // Note: Error bypassed normal RuntimeException catch cleanly, simulating JVM crash after keystore publish!
            Path journalFile = journalMgr.resolveJournalPath(restoreIdRollback);
            assertTrue(Files.exists(journalFile));
        } finally {
            SecurityContextHolder.clearContext();
        }

        // Stage 2: Restart -> must roll back keystore to preRollbackSha, clean .tmp & .journal.json, and keep sentinel key!
        try (ConfigurableApplicationContext ctx2 = SpringApplication.run(TrustGuardApplication.class, args)) {
            ProtectedKeyStore ks2 = ctx2.getBean(ProtectedKeyStore.class);
            RestoreJournalManager journalMgr2 = ctx2.getBean(RestoreJournalManager.class);
            RestoreCommitMarkerRepository markerRepo2 = ctx2.getBean(RestoreCommitMarkerRepository.class);

            assertFalse(Files.exists(ks2.getRecoveryDirectory().resolve("leftover.journal.tmp")));
            assertFalse(Files.exists(journalMgr2.resolveJournalPath(restoreIdRollback)));
            assertTrue(markerRepo2.findByRestoreId(restoreIdRollback).isEmpty());
            assertEquals(preRollbackSha, FileDurabilityUtil.sha256Hex(ksPath));
            assertTrue(ks2.contains(postMarkerKeyId));

            // Now simulate crash AFTER DB commit marker, BEFORE final cleanup (corrupt brief-alice first to verify commit took effect)
            ResourceRepository resRepo2 = ctx2.getBean(ResourceRepository.class);
            ResourceEntity brief = resRepo2.findByResourceKey("brief-alice").orElseThrow();
            brief.setAllowedServices("broken-before-forward-restore");
            resRepo2.saveAndFlush(brief);

            asAdmin();
            BackupRecoveryService backupService2 = ctx2.getBean(BackupRecoveryService.class);
            final String[] capturedForwardId = new String[1];
            backupService2.setRestoreCrashHook(new BackupRecoveryService.RestoreCrashHook() {
                @Override
                public void afterDbCommitBeforeCleanup(String restoreId) {
                    capturedForwardId[0] = restoreId;
                    throw new SimulatedProcessCrashError();
                }
            });
            try {
                assertThrows(SimulatedProcessCrashError.class, () -> backupService2.restoreBackup(backupId));
            } finally {
                backupService2.setRestoreCrashHook(null);
            }
            restoreIdForward = capturedForwardId[0];
            assertTrue(Files.exists(journalMgr2.resolveJournalPath(restoreIdForward)));
            assertTrue(Files.exists(journalMgr2.resolveRecoveryFile(restoreIdForward + ".keystore.pre")));
        } finally {
            SecurityContextHolder.clearContext();
        }

        // Stage 3: Restart -> must recover FORWARD using DB_COMMITTED marker, preserve restored DB, and clean .keystore.pre
        try (ConfigurableApplicationContext ctx3 = SpringApplication.run(TrustGuardApplication.class, args)) {
            RestoreJournalManager journalMgr3 = ctx3.getBean(RestoreJournalManager.class);
            ResourceRepository resRepo3 = ctx3.getBean(ResourceRepository.class);
            RestoreCommitMarkerRepository markerRepo3 = ctx3.getBean(RestoreCommitMarkerRepository.class);

            assertFalse(Files.exists(journalMgr3.resolveJournalPath(restoreIdForward)));
            assertFalse(Files.exists(journalMgr3.resolveRecoveryFile(restoreIdForward + ".keystore.pre")));
            assertTrue(markerRepo3.findByRestoreId(restoreIdForward).isPresent());
            assertEquals("portal,catalog,vault", resRepo3.findByResourceKey("brief-alice").orElseThrow().getAllowedServices());

            // Stage 3b: Prepare an unrecoverable interrupted restore (corrupted .keystore.pre before DB commit) -> next boot MUST fail closed!
            asAdmin();
            BackupRecoveryService backupService3 = ctx3.getBean(BackupRecoveryService.class);
            backupService3.setRestoreCrashHook(new BackupRecoveryService.RestoreCrashHook() {
                @Override
                public void afterKeystorePublishBeforeDbCommit(String restoreId) {
                    try {
                        Files.writeString(journalMgr3.resolveRecoveryFile(restoreId + ".keystore.pre"), "tampered-pre");
                    } catch (Exception e) {
                        throw new RuntimeException(e);
                    }
                    throw new SimulatedProcessCrashError();
                }
            });
            try {
                assertThrows(SimulatedProcessCrashError.class, () -> backupService3.restoreBackup(backupId));
            } finally {
                backupService3.setRestoreCrashHook(null);
            }
        } finally {
            SecurityContextHolder.clearContext();
        }

        // Booting with corrupted .keystore.pre before DB commit MUST fail closed at startup!
        assertThrows(RuntimeException.class, () -> {
            try (ConfigurableApplicationContext ignored = SpringApplication.run(TrustGuardApplication.class, args)) {
                fail("Context should have failed closed during StartupRecoveryLifecycle");
            }
        });
    }

    @Test
    void safeguardB_runtimeFailedRecoveryGateBlocksTrafficWith503UntilVerifiedRecoverySucceeds() throws Exception {
        String dbUrl = "jdbc:h2:file:" + tempDir.resolve("safeguardb-db").toAbsolutePath() + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE";
        Path ksPath = tempDir.resolve("safeguardb-ks.json").toAbsolutePath();
        String[] args = buildArgs(dbUrl, ksPath.toString(), "", "");

        try (ConfigurableApplicationContext ctx = SpringApplication.run(TrustGuardApplication.class, args)) {
            WebApplicationContext wac = (WebApplicationContext) ctx;
            MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(wac).apply(springSecurity()).build();
            ObjectMapper mapper = ctx.getBean(ObjectMapper.class);
            BackupRecoveryService backupService = ctx.getBean(BackupRecoveryService.class);
            StartupRecoveryState recoveryState = ctx.getBean(StartupRecoveryState.class);
            RestoreJournalManager journalMgr = ctx.getBean(RestoreJournalManager.class);
            AccessControlService accessService = ctx.getBean(AccessControlService.class);

            // Normal readiness works; transient recovery window blocks HTTP traffic with 503 SERVICE_RECOVERING
            assertTrue(recoveryState.isReady());
            mockMvc.perform(get("/api/v1/health")).andExpect(status().isOk());

            recoveryState.markRecovering("Startup journal reconciliation in progress");
            mockMvc.perform(get("/api/v1/health"))
                    .andExpect(status().isServiceUnavailable())
                    .andExpect(jsonPath("$.code").value("SERVICE_RECOVERING"));
            recoveryState.markReady();
            mockMvc.perform(get("/api/v1/health")).andExpect(status().isOk());

            asAdmin();
            String validBackupId = backupService.createBackup().backupId();

            // Simulate runtime interrupted restore whose rollback cannot safely complete (delete .keystore.pre right before failure)
            backupService.setRestoreCrashHook(new BackupRecoveryService.RestoreCrashHook() {
                @Override
                public void afterKeystorePublishBeforeDbCommit(String restoreId) {
                    try {
                        Files.deleteIfExists(journalMgr.resolveRecoveryFile(restoreId + ".keystore.pre"));
                    } catch (Exception e) {
                        throw new RuntimeException(e);
                    }
                    throw new IllegalStateException("Injected pre-DB-commit interrupt with missing .pre");
                }
            });

            ServiceUnavailableRecoveryException thrown;
            try {
                thrown = assertThrows(ServiceUnavailableRecoveryException.class, () -> backupService.restoreBackup(validBackupId));
            } finally {
                backupService.setRestoreCrashHook(null);
            }
            assertEquals("RECOVERY_FAILED_LOCKED", thrown.getCode());

            // Coordinator writeLock has ALREADY released, yet persistent failed-recovery lock keeps HTTP traffic blocked at 503!
            assertTrue(recoveryState.isFailedRecoveryLocked());
            assertFalse(recoveryState.isReady());

            mockMvc.perform(get("/api/v1/health"))
                    .andExpect(status().isServiceUnavailable())
                    .andExpect(jsonPath("$.code").value("RECOVERY_FAILED_LOCKED"));
            mockMvc.perform(post("/api/v1/auth/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(mapper.writeValueAsString(Map.of("username", "alice", "password", "TgTestOnly#Seed!2026"))))
                    .andExpect(status().isServiceUnavailable())
                    .andExpect(jsonPath("$.code").value("RECOVERY_FAILED_LOCKED"));
            mockMvc.perform(get("/api/v1/resources"))
                    .andExpect(status().isServiceUnavailable())
                    .andExpect(jsonPath("$.code").value("RECOVERY_FAILED_LOCKED"));

            // Direct non-recovery coordinator operations also stay blocked until verified recovery runs
            asUser("alice");
            assertThrows(ServiceUnavailableRecoveryException.class, () -> accessService.listResources());

            // Also confirm transiently unready state during recovery returns 503 SERVICE_RECOVERING cleanly
            recoveryState.markRecovering("Verifying recovery window");
            mockMvc.perform(get("/api/v1/health"))
                    .andExpect(status().isServiceUnavailable())
                    .andExpect(jsonPath("$.code").value("RECOVERY_FAILED_LOCKED"));

            // Verified recovery completes cleanly -> readiness returns and HTTP + service traffic work again!
            asAdmin();
            BackupResponse recovered = backupService.restoreBackup(validBackupId);
            assertEquals("RESTORED", recovered.restoreStatus());
            assertTrue(recoveryState.isReady());
            assertFalse(recoveryState.isFailedRecoveryLocked());

            mockMvc.perform(get("/api/v1/health")).andExpect(status().isOk());
            asUser("alice");
            assertFalse(accessService.listResources().isEmpty());
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    @Test
    void concurrentMessagingKeyRotationResourceAccessAndRestoreCompleteWithoutDeadlockOrLostEphemeralKeys() throws Exception {
        String dbUrl = "jdbc:h2:file:" + tempDir.resolve("conc-db").toAbsolutePath() + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE";
        Path ksPath = tempDir.resolve("conc-ks.json").toAbsolutePath();
        String[] args = buildArgs(dbUrl, ksPath.toString(), "", "");

        try (ConfigurableApplicationContext ctx = SpringApplication.run(TrustGuardApplication.class, args)) {
            SecureMessagingService msgService = ctx.getBean(SecureMessagingService.class);
            AccessControlService accessService = ctx.getBean(AccessControlService.class);
            KeyManagementService keyService = ctx.getBean(KeyManagementService.class);
            BackupRecoveryService backupService = ctx.getBean(BackupRecoveryService.class);
            ProtectedKeyStore ks = ctx.getBean(ProtectedKeyStore.class);
            AuditLogService auditService = ctx.getBean(AuditLogService.class);
            DeviceRepository deviceRepo = ctx.getBean(DeviceRepository.class);

            long aliceDevId = deviceRepo.findFirstByOwnerUsernameAndStatusOrderByEnrolledAtDesc("alice", "ACTIVE").orElseThrow().getId();
            long bobDevId = deviceRepo.findFirstByOwnerUsernameAndStatusOrderByEnrolledAtDesc("bob", "ACTIVE").orElseThrow().getId();

            asAdmin();
            String baseBackupId = backupService.createBackup().backupId();
            SecurityContextHolder.clearContext();

            ExecutorService pool = Executors.newFixedThreadPool(8);
            CountDownLatch startGate = new CountDownLatch(1);
            AtomicBoolean stop = new AtomicBoolean(false);
            List<Future<?>> futures = new ArrayList<>();

            try {
                // 3 messaging workers sending + immediately receiving their own messages concurrently with restore/rotation
                for (int w = 0; w < 3; w++) {
                    final int workerIdx = w;
                    futures.add(pool.submit(() -> {
                        startGate.await(5, TimeUnit.SECONDS);
                        for (int iter = 0; iter < 8 && !stop.get(); iter++) {
                            String msgId = "conc-msg-" + workerIdx + "-" + iter + "-" + UUID.randomUUID().toString().substring(0, 6);
                            String payload = "Concurrent E2E body " + msgId;
                            setAuth("alice", "ROLE_USER");
                            try {
                                msgService.sendMessage(new SendMessageRequest(
                                        "bob", aliceDevId, bobDevId, payload, msgId, false, false));
                                assertTrue(ks.contains("eph-" + msgId + "-priv"), "Ephemeral key vanished before delivery for " + msgId);
                            } finally {
                                SecurityContextHolder.clearContext();
                            }

                            setAuth("bob", "ROLE_USER");
                            try {
                                SecureMessageResponse delivered = msgService.receiveMessage(msgId, new ReceiveMessageRequest("bob", null));
                                assertEquals("DELIVERED", delivered.status());
                                assertEquals(payload, delivered.decryptedPlaintext());
                            } finally {
                                SecurityContextHolder.clearContext();
                            }
                        }
                        return null;
                    }));
                }

                // 2 resource access workers continuously reading/decrypting brief-alice concurrently with key rotation & restore
                for (int r = 0; r < 2; r++) {
                    final int readerIdx = r;
                    futures.add(pool.submit(() -> {
                        startGate.await(5, TimeUnit.SECONDS);
                        setAuth("alice", "ROLE_USER");
                        try {
                            for (int iter = 0; iter < 12 && !stop.get(); iter++) {
                                AccessCheckResponse resp = accessService.checkAccess(new AccessCheckRequest(
                                        null, false, null, "portal", "vault", "brief-alice", "read",
                                        "node-alpha", null, false, null, null, "conc-read-" + readerIdx + "-" + iter + "-" + UUID.randomUUID().toString().substring(0, 4)
                                ));
                                assertEquals("ALLOW", resp.decision());
                                assertTrue(resp.body().contains("Synthetic Brief Body"));
                            }
                        } finally {
                            SecurityContextHolder.clearContext();
                        }
                        return null;
                    }));
                }

                // 1 key rotation worker preparing + acknowledging + committing v2 & v3
                futures.add(pool.submit(() -> {
                    startGate.await(5, TimeUnit.SECONDS);
                    setAuth("admin", "ROLE_ADMIN");
                    try {
                        for (int rot = 0; rot < 2; rot++) {
                            KeyVersionResponse prep = keyService.prepareKey("trustguard-data-key", 60);
                            keyService.acknowledgeKey(prep.id(), null);
                            KeyVersionResponse committed = keyService.commitKey(prep.id());
                            assertEquals("COMMITTED", committed.status());
                        }
                    } finally {
                        SecurityContextHolder.clearContext();
                    }
                    return null;
                }));

                // 1 backup + restore worker interleaving coupled backup & staged restore
                futures.add(pool.submit(() -> {
                    startGate.await(5, TimeUnit.SECONDS);
                    setAuth("admin", "ROLE_ADMIN");
                    try {
                        backupService.restoreBackup(baseBackupId);
                        BackupResponse secondBak = backupService.createBackup();
                        backupService.restoreBackup(secondBak.backupId());
                    } finally {
                        SecurityContextHolder.clearContext();
                    }
                    return null;
                }));

                startGate.countDown();
                for (Future<?> f : futures) {
                    f.get(45, TimeUnit.SECONDS);
                }
            } finally {
                stop.set(true);
                pool.shutdownNow();
            }

            // Final invariants after concurrent storm: higher committed key preserved, brief-alice decryptable, audit chain intact
            assertTrue(keyService.getActiveCommittedKey().getVersionNumber() >= 3);
            assertTrue(auditService.verifyChainReadOnly().valid());
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    @Test
    void subphase1_preMutationValidationRejectsTamperedItemsMismatchedKeysMissingKeysAndCorruptSameVersionCiphertext() throws Exception {
        String dbUrl = "jdbc:h2:file:" + tempDir.resolve("sub1-db").toAbsolutePath() + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE";
        Path ksPath = tempDir.resolve("sub1-ks.json").toAbsolutePath();
        String[] args = buildArgs(dbUrl, ksPath.toString(), "", "");

        try (ConfigurableApplicationContext ctx = SpringApplication.run(TrustGuardApplication.class, args)) {
            BackupRecoveryService backupService = ctx.getBean(BackupRecoveryService.class);
            BackupRecordRepository backupRepo = ctx.getBean(BackupRecordRepository.class);
            BackupItemRepository itemRepo = ctx.getBean(BackupItemRepository.class);
            ResourceRepository resourceRepo = ctx.getBean(ResourceRepository.class);
            DeviceRepository deviceRepo = ctx.getBean(DeviceRepository.class);
            SessionRecordRepository sessionRepo = ctx.getBean(SessionRecordRepository.class);
            SecureMessageRepository messageRepo = ctx.getBean(SecureMessageRepository.class);
            SecureMessagingService msgService = ctx.getBean(SecureMessagingService.class);
            SessionService sessionService = ctx.getBean(SessionService.class);
            ProtectedKeyStore ks = ctx.getBean(ProtectedKeyStore.class);
            KeyBackupVerifier verifier = ctx.getBean(KeyBackupVerifier.class);
            PostQuantumCryptoService crypto = ctx.getBean(PostQuantumCryptoService.class);
            ObjectMapper mapper = ctx.getBean(ObjectMapper.class);

            long aliceDevId = deviceRepo.findFirstByOwnerUsernameAndStatusOrderByEnrolledAtDesc("alice", "ACTIVE").orElseThrow().getId();
            long bobDevId = deviceRepo.findFirstByOwnerUsernameAndStatusOrderByEnrolledAtDesc("bob", "ACTIVE").orElseThrow().getId();

            // Create live state (pending message, active session, live resource modification after backup)
            asAdmin();
            String validBackupId = backupService.createBackup().backupId();

            asUser("alice");
            String pendingMsgId = "sub1-pend-" + UUID.randomUUID().toString().substring(0, 6);
            msgService.sendMessage(new SendMessageRequest("bob", aliceDevId, bobDevId, "Subphase 1 active secret", pendingMsgId, false, false));
            SessionRecordEntity liveSession = sessionService.openSession(bobDevId);

            ResourceEntity liveBrief = resourceRepo.findByResourceKey("brief-alice").orElseThrow();
            liveBrief.setAllowedServices("portal,vault,live-sentinel");
            resourceRepo.saveAndFlush(liveBrief);

            String liveKsShaBefore = FileDurabilityUtil.sha256Hex(ksPath);
            String liveKekShaBefore = FileDurabilityUtil.sha256Hex(ks.getLocalKekPath());
            long deviceCountBefore = deviceRepo.count();
            long sessionCountBefore = sessionRepo.count();
            long messageCountBefore = messageRepo.count();

            // Helper lambda asserting ZERO live mutation after any failed restore/verify
            Runnable assertLiveUnchanged = () -> {
                try {
                    assertEquals(liveKsShaBefore, FileDurabilityUtil.sha256Hex(ksPath));
                    assertEquals(liveKekShaBefore, FileDurabilityUtil.sha256Hex(ks.getLocalKekPath()));
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
                assertEquals(deviceCountBefore, deviceRepo.count());
                assertEquals(sessionCountBefore, sessionRepo.count());
                assertEquals(messageCountBefore, messageRepo.count());
                assertEquals("portal,vault,live-sentinel", resourceRepo.findByResourceKey("brief-alice").orElseThrow().getAllowedServices());
                assertEquals("ACTIVE", sessionRepo.findBySessionId(liveSession.getSessionId()).orElseThrow().getStatus());
                assertTrue(ks.contains("eph-" + pendingMsgId + "-priv"));
                assertFalse(Files.exists(ks.getRecoveryDirectory()) && hasAnyJournalOrArtifact(ks.getRecoveryDirectory()));
            };

            asAdmin();
            BackupRecordEntity origRec = backupRepo.findByBackupId(validBackupId).orElseThrow();
            List<BackupItemEntity> origItems = itemRepo.findByBackupRecordId(origRec.getId());
            Path envPath = ks.getBackupsDirectory().resolve(origRec.getKeystoreBackupFile());
            byte[] origEnvBytes = Files.readAllBytes(envPath);

            // 1. Tamper BackupItemEntity checksum/payload -> verify CORRUPTED, restore REJECTED
            BackupItemEntity targetItem = origItems.stream()
                    .filter(i -> "RESOURCE_CIPHERTEXT".equals(i.getItemType()) && "brief-alice".equals(i.getItemKey()))
                    .findFirst().orElseThrow();
            String origItemJson = targetItem.getSerializedDataJson();
            String origItemSha = targetItem.getItemChecksumSha256();
            targetItem.setItemChecksumSha256("0".repeat(64));
            itemRepo.saveAndFlush(targetItem);
            assertEquals("CORRUPTED", backupService.verifyBackup(validBackupId).verificationStatus());
            assertThrows(IntegrityViolationException.class, () -> backupService.restoreBackup(validBackupId));
            assertLiveUnchanged.run();
            targetItem.setItemChecksumSha256(origItemSha);
            itemRepo.saveAndFlush(targetItem);

            // Extra duplicate item row -> rejected
            BackupItemEntity extraItem = new BackupItemEntity();
            extraItem.setBackupRecord(origRec);
            extraItem.setItemType(targetItem.getItemType());
            extraItem.setItemKey(targetItem.getItemKey());
            extraItem.setItemChecksumSha256(origItemSha);
            extraItem.setSerializedDataJson(origItemJson);
            extraItem = itemRepo.saveAndFlush(extraItem);
            assertEquals("CORRUPTED", backupService.verifyBackup(validBackupId).verificationStatus());
            assertThrows(IntegrityViolationException.class, () -> backupService.restoreBackup(validBackupId));
            assertLiveUnchanged.run();
            itemRepo.delete(extraItem);
            itemRepo.flush();

            // Missing item row -> rejected
            BackupItemEntity devItem = origItems.stream().filter(i -> "DEVICE_STATE".equals(i.getItemType())).findFirst().orElseThrow();
            itemRepo.delete(devItem);
            itemRepo.flush();
            assertEquals("CORRUPTED", backupService.verifyBackup(validBackupId).verificationStatus());
            assertThrows(IntegrityViolationException.class, () -> backupService.restoreBackup(validBackupId));
            assertLiveUnchanged.run();

            BackupItemEntity restoredDevItem = new BackupItemEntity();
            restoredDevItem.setBackupRecord(origRec);
            restoredDevItem.setItemType(devItem.getItemType());
            restoredDevItem.setItemKey(devItem.getItemKey());
            restoredDevItem.setItemChecksumSha256(devItem.getItemChecksumSha256());
            restoredDevItem.setSerializedDataJson(devItem.getSerializedDataJson());
            itemRepo.saveAndFlush(restoredDevItem);

            // Restore clean state sanity check before re-signed tampering cases
            assertEquals("VERIFIED", backupService.verifyBackup(validBackupId).verificationStatus());

            // Helper to re-encrypt/resign manipulated backup snapshot & keystore map with valid HMAC
            Map<String, Object> envMap = mapper.readValue(origEnvBytes, new TypeReference<>() {});
            byte[] origRawKs = Base64.getDecoder().decode(String.valueOf(envMap.get("keystoreContentB64")));

            // 2. Mismatched ML-KEM & ML-DSA private/public keys inside an otherwise HMAC-valid backup
            PostQuantumCryptoService.RawKeyPair wrongKem = crypto.generateMlKem768KeyPair();
            PostQuantumCryptoService.RawKeyPair wrongDsa = crypto.generateMlDsa65KeyPair();
            try {
                // 2a: Mismatched device ML-KEM, device ML-DSA, and KeyVersion ML-KEM private keys
                for (String tamperedKeyId : List.of("dev-alice-01-kem-priv", "dev-alice-01-dsa-priv",
                        KeyManagementService.kemPrivSecretId(KeyManagementService.DEFAULT_ALIAS, 1))) {
                    byte[] rogueSecret = tamperedKeyId.endsWith("-dsa-priv") ? wrongDsa.privateKey() : wrongKem.privateKey();
                    byte[] forgedRawKs = replaceKeystoreEntryWithTempStore(tempDir, ctx.getEnvironment(), origRawKs, tamperedKeyId, rogueSecret);
                    resignEnvelope(verifier, origRec, origRec.getPayloadSnapshotJson(), forgedRawKs, envPath, mapper);
                    backupRepo.saveAndFlush(origRec);

                    assertEquals("CORRUPTED", backupService.verifyBackup(validBackupId).verificationStatus());
                    assertThrows(IntegrityViolationException.class, () -> backupService.restoreBackup(validBackupId));
                    assertLiveUnchanged.run();
                }
            } finally {
                crypto.zeroize(wrongKem.privateKey(), wrongDsa.privateKey());
            }

            // 2b: Missing required DEK or device private key in .keystore.enc -> rejected
            for (String omittedKeyId : List.of(
                    KeyManagementService.dekSecretId(KeyManagementService.DEFAULT_ALIAS, 1),
                    "dev-bob-01-kem-priv",
                    "dev-bob-01-dsa-priv")) {
                Map<String, String> ksMap = mapper.readValue(origRawKs, new TypeReference<>() {});
                assertNotNull(ksMap.remove(omittedKeyId), "Expected key present: " + omittedKeyId);
                byte[] strippedRawKs = mapper.writerWithDefaultPrettyPrinter().writeValueAsBytes(ksMap);
                resignEnvelope(verifier, origRec, origRec.getPayloadSnapshotJson(), strippedRawKs, envPath, mapper);
                backupRepo.saveAndFlush(origRec);

                assertEquals("CORRUPTED", backupService.verifyBackup(validBackupId).verificationStatus());
                assertThrows(IntegrityViolationException.class, () -> backupService.restoreBackup(validBackupId));
                assertLiveUnchanged.run();
            }

            // 3. Corrupted same-version resource ciphertext even with recomputed checksum, items & valid HMAC -> rejected!
            Map<String, Object> tamperedSnap = mapper.readValue(origRec.getPayloadSnapshotJson(), new TypeReference<>() {});
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> snapRes = (List<Map<String, Object>>) tamperedSnap.get("resources");
            for (Map<String, Object> sr : snapRes) {
                if ("brief-alice".equals(sr.get("resourceKey"))) {
                    byte[] ct = Base64.getDecoder().decode(String.valueOf(sr.get("contentCiphertextB64")));
                    ct[0] ^= 0x5A;
                    sr.put("contentCiphertextB64", Base64.getEncoder().encodeToString(ct));
                }
            }
            String tamperedSnapJson = CanonicalJsonUtil.toCanonicalJson(tamperedSnap);
            for (BackupItemEntity item : itemRepo.findByBackupRecordId(origRec.getId())) {
                if ("RESOURCE_CIPHERTEXT".equals(item.getItemType()) && "brief-alice".equals(item.getItemKey())) {
                    Map<String, Object> m = snapRes.stream().filter(r -> "brief-alice".equals(r.get("resourceKey"))).findFirst().orElseThrow();
                    String updatedItemJson = CanonicalJsonUtil.toCanonicalJson(m);
                    item.setSerializedDataJson(updatedItemJson);
                    item.setItemChecksumSha256(HashUtil.sha256Hex(updatedItemJson));
                    itemRepo.saveAndFlush(item);
                }
            }
            resignEnvelope(verifier, origRec, tamperedSnapJson, origRawKs, envPath, mapper);
            backupRepo.saveAndFlush(origRec);

            assertEquals("CORRUPTED", backupService.verifyBackup(validBackupId).verificationStatus());
            assertThrows(IntegrityViolationException.class, () -> backupService.restoreBackup(validBackupId));
            assertLiveUnchanged.run();

            asUser("bob");
            assertEquals("Subphase 1 active secret", msgService.receiveMessage(pendingMsgId, new ReceiveMessageRequest("bob", null)).decryptedPlaintext());
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    @Test
    void subphase2_runtimeAndJournalFailClosedPathsAndTerminalJournalStartup() throws Exception {
        String dbUrl = "jdbc:h2:file:" + tempDir.resolve("sub2-db").toAbsolutePath() + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE";
        Path ksPath = tempDir.resolve("sub2-ks.json").toAbsolutePath();
        String[] args = buildArgs(dbUrl, ksPath.toString(), "", "");

        // Part A: No-prior-keystore (!prePresent) rollback, DB failure during rollback, journal-write failure, Error preservation, & post-commit failure
        try (ConfigurableApplicationContext ctx = SpringApplication.run(TrustGuardApplication.class, args)) {
            WebApplicationContext wac = (WebApplicationContext) ctx;
            MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(wac).apply(springSecurity()).build();
            BackupRecoveryService backupService = ctx.getBean(BackupRecoveryService.class);
            ProtectedKeyStore ks = ctx.getBean(ProtectedKeyStore.class);
            RestoreJournalManager journalMgr = ctx.getBean(RestoreJournalManager.class);
            StartupRecoveryState recoveryState = ctx.getBean(StartupRecoveryState.class);
            JdbcTemplate jdbc = ctx.getBean(JdbcTemplate.class);
            ObjectMapper mapper = ctx.getBean(ObjectMapper.class);

            asAdmin();
            String validBackupId = backupService.createBackup().backupId();

            // 1. No-prior-keystore (!prePresent) rollback: delete live keystore, abort restore before DB commit -> must remove published livePath and clear entries!
            byte[] originalLiveBytes = Files.readAllBytes(ksPath);
            Files.deleteIfExists(ksPath);
            ks.clearEntriesWithoutLiveFile();
            assertFalse(Files.exists(ksPath));

            backupService.setRestoreCrashHook(new BackupRecoveryService.RestoreCrashHook() {
                @Override
                public void afterKeystorePublishBeforeDbCommit(String restoreId) {
                    assertTrue(Files.exists(ksPath));
                    throw new IllegalStateException("Injected pre-DB failure during !prePresent restore");
                }
            });
            try {
                assertThrows(IllegalStateException.class, () -> backupService.restoreBackup(validBackupId));
            } finally {
                backupService.setRestoreCrashHook(null);
            }
            assertFalse(Files.exists(ksPath), "Uncommitted live keystore must be removed on !prePresent rollback");
            assertTrue(ks.listKeyIdsWithPrefix("").isEmpty(), "In-memory keystore must not retain uncommitted keys after !prePresent rollback");

            // Restore live file cleanly for subsequent tests
            Files.write(ksPath, originalLiveBytes);
            ks.reloadFromDisk();
            String sentinelKey = "sub2-pre-sentinel";
            ks.storeSecret(sentinelKey, "pre-sentinel-value".getBytes(StandardCharsets.UTF_8));
            String preSha = FileDurabilityUtil.sha256Hex(ksPath);

            // 2. Runtime Error after publication with intact .pre -> rolls back partial live state AND preserves original Error
            backupService.setRestoreCrashHook(new BackupRecoveryService.RestoreCrashHook() {
                @Override
                public void afterKeystorePublishBeforeDbCommit(String restoreId) {
                    throw new AssertionError("Injected runtime Error after publish");
                }
            });
            try {
                AssertionError err = assertThrows(AssertionError.class, () -> backupService.restoreBackup(validBackupId));
                assertEquals("Injected runtime Error after publish", err.getMessage());
            } finally {
                backupService.setRestoreCrashHook(null);
            }
            assertEquals(preSha, FileDurabilityUtil.sha256Hex(ksPath));
            assertTrue(ks.contains(sentinelKey));

            // 3. Runtime Error after publication with missing .pre -> enters FAILED_LOCKED, returns 503, AND preserves original Error
            backupService.setRestoreCrashHook(new BackupRecoveryService.RestoreCrashHook() {
                @Override
                public void afterKeystorePublishBeforeDbCommit(String restoreId) {
                    try {
                        Files.deleteIfExists(journalMgr.resolveRecoveryFile(restoreId + ".keystore.pre"));
                    } catch (Exception e) {
                        throw new RuntimeException(e);
                    }
                    throw new AssertionError("Injected unrecoverable Error after publish");
                }
            });
            try {
                AssertionError err = assertThrows(AssertionError.class, () -> backupService.restoreBackup(validBackupId));
                assertEquals("Injected unrecoverable Error after publish", err.getMessage());
                assertTrue(err.getSuppressed().length >= 1);
                assertTrue(err.getSuppressed()[0] instanceof ServiceUnavailableRecoveryException);
            } finally {
                backupService.setRestoreCrashHook(null);
            }
            assertTrue(recoveryState.isFailedRecoveryLocked());
            mockMvc.perform(get("/api/v1/health")).andExpect(status().isServiceUnavailable())
                    .andExpect(jsonPath("$.code").value("RECOVERY_FAILED_LOCKED"));

            // Unlock cleanly before next subcase
            Files.write(ksPath, originalLiveBytes);
            ks.reloadFromDisk();
            assertEquals("RESTORED", backupService.restoreBackup(validBackupId).restoreStatus());
            assertTrue(recoveryState.isReady());

            // 4. DB failure during rollback (commit-marker lookup fails inside rollbackOrFailClosed) -> FAILED_LOCKED / 503 + preserves .pre/journal
            final String[] capturedDbFailId = new String[1];
            backupService.setRestoreCrashHook(new BackupRecoveryService.RestoreCrashHook() {
                @Override
                public void afterKeystorePublishBeforeDbCommit(String restoreId) {
                    capturedDbFailId[0] = restoreId;
                    jdbc.execute("ALTER TABLE restore_commit_markers RENAME TO restore_commit_markers_tmp_bak");
                    throw new IllegalStateException("Simulated pre-commit failure before DB drop");
                }
            });
            try {
                ServiceUnavailableRecoveryException lockEx = assertThrows(
                        ServiceUnavailableRecoveryException.class,
                        () -> backupService.restoreBackup(validBackupId));
                assertEquals("RECOVERY_FAILED_LOCKED", lockEx.getCode());
            } finally {
                backupService.setRestoreCrashHook(null);
                jdbc.execute("ALTER TABLE restore_commit_markers_tmp_bak RENAME TO restore_commit_markers");
            }
            assertTrue(recoveryState.isFailedRecoveryLocked());
            assertTrue(Files.exists(journalMgr.resolveRecoveryFile(capturedDbFailId[0] + ".keystore.pre")));
            assertTrue(Files.exists(journalMgr.resolveJournalPath(capturedDbFailId[0])));
            mockMvc.perform(get("/api/v1/resources")).andExpect(status().isServiceUnavailable())
                    .andExpect(jsonPath("$.code").value("RECOVERY_FAILED_LOCKED"));
            assertEquals("RESTORED", backupService.restoreBackup(validBackupId).restoreStatus());

            // 5. Journal-write failure during recovery -> FAILED_LOCKED / 503 + preserves recovery artifacts
            Path recoveryDir = ks.getRecoveryDirectory();
            final String[] capturedJournalWriteId = new String[1];
            backupService.setRestoreCrashHook(new BackupRecoveryService.RestoreCrashHook() {
                @Override
                public void afterKeystorePublishBeforeDbCommit(String restoreId) {
                    capturedJournalWriteId[0] = restoreId;
                    try {
                        Files.setPosixFilePermissions(recoveryDir, java.util.Set.of(
                                java.nio.file.attribute.PosixFilePermission.OWNER_READ,
                                java.nio.file.attribute.PosixFilePermission.OWNER_EXECUTE));
                    } catch (Exception e) {
                        throw new RuntimeException(e);
                    }
                    throw new IllegalStateException("Injected error before journal write");
                }
            });
            try {
                ServiceUnavailableRecoveryException lockEx = assertThrows(
                        ServiceUnavailableRecoveryException.class,
                        () -> backupService.restoreBackup(validBackupId));
                assertEquals("RECOVERY_FAILED_LOCKED", lockEx.getCode());
            } finally {
                backupService.setRestoreCrashHook(null);
                Files.setPosixFilePermissions(recoveryDir, java.util.Set.of(
                        java.nio.file.attribute.PosixFilePermission.OWNER_READ,
                        java.nio.file.attribute.PosixFilePermission.OWNER_WRITE,
                        java.nio.file.attribute.PosixFilePermission.OWNER_EXECUTE));
            }
            assertTrue(recoveryState.isFailedRecoveryLocked());
            assertTrue(Files.exists(journalMgr.resolveRecoveryFile(capturedJournalWriteId[0] + ".keystore.pre")));
            assertTrue(Files.exists(journalMgr.resolveJournalPath(capturedJournalWriteId[0])));
            mockMvc.perform(get("/api/v1/health")).andExpect(status().isServiceUnavailable())
                    .andExpect(jsonPath("$.code").value("RECOVERY_FAILED_LOCKED"));
            assertEquals("RESTORED", backupService.restoreBackup(validBackupId).restoreStatus());

            // 6. Recovery failure after publication & DB commit (post-commit live keystore corrupted while .staged moved) -> FAILED_LOCKED / 503 + preserves .pre & journal
            final String[] capturedPostCommitId = new String[1];
            backupService.setRestoreCrashHook(new BackupRecoveryService.RestoreCrashHook() {
                @Override
                public void afterDbCommitBeforeCleanup(String restoreId) {
                    capturedPostCommitId[0] = restoreId;
                    try {
                        Files.writeString(ksPath, "{corrupted-post-commit");
                    } catch (Exception e) {
                        throw new RuntimeException(e);
                    }
                    throw new IllegalStateException("Simulated post-commit interrupt with corrupt live keystore");
                }
            });
            try {
                ServiceUnavailableRecoveryException lockEx = assertThrows(
                        ServiceUnavailableRecoveryException.class,
                        () -> backupService.restoreBackup(validBackupId));
                assertEquals("RECOVERY_FAILED_LOCKED", lockEx.getCode());
            } finally {
                backupService.setRestoreCrashHook(null);
            }
            assertTrue(recoveryState.isFailedRecoveryLocked());
            assertTrue(Files.exists(journalMgr.resolveRecoveryFile(capturedPostCommitId[0] + ".keystore.pre")));
            assertTrue(Files.exists(journalMgr.resolveJournalPath(capturedPostCommitId[0])));
            RestoreJournalManager.RestoreJournal lockedJournal = mapper.readValue(
                    Files.readString(journalMgr.resolveJournalPath(capturedPostCommitId[0])),
                    RestoreJournalManager.RestoreJournal.class);
            assertEquals(RestoreJournalManager.JournalState.FAILED_LOCKED, lockedJournal.state());
            mockMvc.perform(get("/api/v1/health")).andExpect(status().isServiceUnavailable())
                    .andExpect(jsonPath("$.code").value("RECOVERY_FAILED_LOCKED"));
            assertEquals("RESTORED", backupService.restoreBackup(validBackupId).restoreStatus());
        } finally {
            SecurityContextHolder.clearContext();
        }

        // Part B: Terminal COMPLETED/ROLLED_BACK journal + unreadable live keystore MUST fail closed on startup & preserve artifacts
        String dbUrlTerm = "jdbc:h2:file:" + tempDir.resolve("sub2-term-db").toAbsolutePath() + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE";
        Path ksPathTerm = tempDir.resolve("sub2-term-ks.json").toAbsolutePath();
        String[] termArgs = buildArgs(dbUrlTerm, ksPathTerm.toString(), "", "");
        Path terminalJournalPath;
        Path terminalPrePath;
        try (ConfigurableApplicationContext ctxTerm = SpringApplication.run(TrustGuardApplication.class, termArgs)) {
            ProtectedKeyStore ksTerm = ctxTerm.getBean(ProtectedKeyStore.class);
            RestoreJournalManager jmTerm = ctxTerm.getBean(RestoreJournalManager.class);
            BackupRecoveryService bsTerm = ctxTerm.getBean(BackupRecoveryService.class);
            asAdmin();
            String bakId = bsTerm.createBackup().backupId();
            assertEquals("RESTORED", bsTerm.restoreBackup(bakId).restoreStatus());

            String fakeRestoreId = "rst-terminal-test";
            terminalPrePath = jmTerm.resolveRecoveryFile(fakeRestoreId + ".keystore.pre");
            Files.createDirectories(ksTerm.getRecoveryDirectory());
            Files.copy(ksPathTerm, terminalPrePath);
            String preSha = FileDurabilityUtil.sha256Hex(terminalPrePath);
            jmTerm.writeJournal(new RestoreJournalManager.RestoreJournal(
                    RestoreJournalManager.JOURNAL_FORMAT_V2,
                    fakeRestoreId,
                    bakId,
                    RestoreJournalManager.JournalState.ROLLED_BACK,
                    true,
                    terminalPrePath.getFileName().toString(),
                    preSha,
                    fakeRestoreId + ".keystore.staged",
                    null,
                    Instant.now().toString(),
                    "Interrupted cleanup test"
            ));
            terminalJournalPath = jmTerm.resolveJournalPath(fakeRestoreId);
            Files.writeString(ksPathTerm, "{corrupted-unreadable-keystore-after-rollback");
        } finally {
            SecurityContextHolder.clearContext();
        }

        assertThrows(RuntimeException.class, () -> {
            try (ConfigurableApplicationContext ignored = SpringApplication.run(TrustGuardApplication.class, termArgs)) {
                fail("Startup must fail closed when terminal ROLLED_BACK journal sees corrupted live keystore");
            }
        });
        assertTrue(Files.exists(terminalJournalPath), "Terminal journal must be preserved when startup verification fails");
        assertTrue(Files.exists(terminalPrePath), "Pre-restore artifact must be preserved when startup verification fails");
    }

    @Test
    void subphase3_startupAndJwtLifecycleDeferKeystoreInitBeforeRecoveryAndPreserveJwtContinuity() throws Exception {
        // 1. Unit lifecycle check: ProtectedKeyStore.init() & JwtService.init() must NOT mutate keystore or cache/persist keys before pending journal recovery
        MockEnvironment localEnv = new MockEnvironment();
        localEnv.setActiveProfiles("local");
        Path deferredDir = tempDir.resolve("sub3-deferred");
        Path deferredKsPath = deferredDir.resolve("sub3-deferred-ks.json");
        Path deferredRecoveryDir = deferredDir.resolve("recovery");
        Files.createDirectories(deferredRecoveryDir);
        Path pendingJournal = deferredRecoveryDir.resolve("rst-sub3-pending.journal.json");
        Files.writeString(pendingJournal, "{\"formatVersion\":\"tg-rst-journal-v2\",\"restoreId\":\"rst-sub3-pending\",\"backupId\":\"bak-x\",\"state\":\"KEYSTORE_PUBLISHING\",\"prePresent\":true}");

        ProtectedKeyStore deferredKs = new ProtectedKeyStore(deferredKsPath.toString(), localEnv, "");
        deferredKs.init();
        assertFalse(Files.exists(deferredKsPath), "ProtectedKeyStore.init() must not create {} before pending journal recovery");

        JwtService deferredJwt = new JwtService(deferredKs, localEnv, "", 3600);
        deferredJwt.init();
        assertEquals(0, deferredJwt.getSigningKeyBits(), "JwtService.init() must not cache or mint a signing key before recovery");
        assertFalse(Files.exists(deferredKsPath), "JwtService.init() must not write a throwaway keystore file");
        assertFalse(deferredKs.contains("jwt-hmac-signing-key"));
        assertThrows(IllegalStateException.class, () -> deferredJwt.generateToken("alice", "USER", 0L));
        assertTrue(deferredJwt.verifyToken("a.b.c").isEmpty());

        // 2. End-to-end startup with pending crash journal & JWT validation/signing continuity across startup AND runtime restore
        clearAuth();
        String dbUrl = "jdbc:h2:file:" + tempDir.resolve("sub3-db").toAbsolutePath() + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE";
        Path ksPath = tempDir.resolve("sub3-ks.json").toAbsolutePath();
        String[] args = buildArgs(dbUrl, ksPath.toString(), "", "");

        String preCrashToken;
        String backupId;
        try (ConfigurableApplicationContext ctx1 = SpringApplication.run(TrustGuardApplication.class, args)) {
            WebApplicationContext wac1 = (WebApplicationContext) ctx1;
            MockMvc mvc1 = MockMvcBuilders.webAppContextSetup(wac1).apply(springSecurity()).build();
            BackupRecoveryService bs1 = ctx1.getBean(BackupRecoveryService.class);
            RestoreJournalManager jm1 = ctx1.getBean(RestoreJournalManager.class);
            JwtService jwt1 = ctx1.getBean(JwtService.class);

            preCrashToken = jwt1.generateToken("alice", "USER", 0L).token();
            clearAuth();
            mvc1.perform(get("/api/v1/auth/me").header("Authorization", "Bearer " + preCrashToken))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.username").value("alice"));

            asAdmin();
            backupId = bs1.createBackup().backupId();

            // Simulate crash right after publishStagedKeystore AND also delete live keystore file while .keystore.pre + KEYSTORE_PUBLISHING journal exist
            bs1.setRestoreCrashHook(new BackupRecoveryService.RestoreCrashHook() {
                @Override
                public void afterKeystorePublishBeforeDbCommit(String restoreId) {
                    try {
                        Files.deleteIfExists(ksPath);
                    } catch (Exception e) {
                        throw new RuntimeException(e);
                    }
                    throw new SimulatedProcessCrashError();
                }
            });
            try {
                assertThrows(SimulatedProcessCrashError.class, () -> bs1.restoreBackup(backupId));
            } finally {
                bs1.setRestoreCrashHook(null);
            }
            assertFalse(Files.exists(ksPath));
        } finally {
            clearAuth();
        }

        // Boot ctx2 with missing ksPath + pending KEYSTORE_PUBLISHING journal -> startup recovery restores .pre BEFORE JwtService binds hmacKey!
        try (ConfigurableApplicationContext ctx2 = SpringApplication.run(TrustGuardApplication.class, args)) {
            WebApplicationContext wac2 = (WebApplicationContext) ctx2;
            MockMvc mvc2 = MockMvcBuilders.webAppContextSetup(wac2).apply(springSecurity()).build();
            JwtService jwt2 = ctx2.getBean(JwtService.class);
            BackupRecoveryService bs2 = ctx2.getBean(BackupRecoveryService.class);
            ProtectedKeyStore ks2 = ctx2.getBean(ProtectedKeyStore.class);

            assertTrue(jwt2.getSigningKeyBits() >= 256);
            assertTrue(jwt2.verifyToken(preCrashToken).isPresent(), "Pre-crash JWT must validate under recovered signing key");
            clearAuth();
            mvc2.perform(get("/api/v1/auth/me").header("Authorization", "Bearer " + preCrashToken))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.username").value("alice"));

            // 3. Runtime restore continuity when JwtService had cached a different key before restoring backup with original jwt-hmac-signing-key
            assertTrue(ks2.eraseIfPresent("jwt-hmac-signing-key"));
            jwt2.initializeOrReloadSigningKeyAfterRecovery(); // simulates temporary mismatched key created when live key was lost
            assertTrue(jwt2.verifyToken(preCrashToken).isEmpty());
            String throwawayToken = jwt2.generateToken("alice", "USER", 0L).token();

            // Wipe live jwt key / keystore so restoreBackup recovers original backed-up jwt-hmac-signing-key and reloads JwtService
            Files.deleteIfExists(ksPath);
            ks2.clearEntriesWithoutLiveFile();
            asAdmin();
            assertEquals("RESTORED", bs2.restoreBackup(backupId).restoreStatus());
            clearAuth();

            // JwtService must have refreshed in-memory key from restored keystore: preCrashToken works again, stale throwawayToken rejected!
            assertTrue(jwt2.verifyToken(preCrashToken).isPresent());
            assertTrue(jwt2.verifyToken(throwawayToken).isEmpty());
            mvc2.perform(get("/api/v1/auth/me").header("Authorization", "Bearer " + preCrashToken))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.username").value("alice"));
            mvc2.perform(get("/api/v1/auth/me").header("Authorization", "Bearer " + throwawayToken))
                    .andExpect(status().isUnauthorized());

            String freshAfterRestoreToken = jwt2.generateToken("alice", "USER", 0L).token();
            mvc2.perform(get("/api/v1/auth/me").header("Authorization", "Bearer " + freshAfterRestoreToken))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.username").value("alice"));
        } finally {
            clearAuth();
        }
    }

    @Test
    void subphase4_concurrentHttpAndCorsPreflightGatingBackupRevocationJwtInvalidationAndMultiAliasRestore() throws Exception {
        String dbUrl = "jdbc:h2:file:" + tempDir.resolve("sub4-db").toAbsolutePath() + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE";
        Path ksPath = tempDir.resolve("sub4-ks.json").toAbsolutePath();
        String[] args = buildArgs(dbUrl, ksPath.toString(), "", "");

        clearAuth();
        try (ConfigurableApplicationContext ctx = SpringApplication.run(TrustGuardApplication.class, args)) {
            WebApplicationContext wac = (WebApplicationContext) ctx;
            MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(wac).apply(springSecurity()).build();
            ObjectMapper mapper = ctx.getBean(ObjectMapper.class);

            BackupRecoveryService backupService = ctx.getBean(BackupRecoveryService.class);
            DeviceService deviceService = ctx.getBean(DeviceService.class);
            KeyManagementService keyService = ctx.getBean(KeyManagementService.class);
            AccessControlService accessService = ctx.getBean(AccessControlService.class);
            ProtectedKeyStore ks = ctx.getBean(ProtectedKeyStore.class);
            RestoreJournalManager journalMgr = ctx.getBean(RestoreJournalManager.class);
            StartupRecoveryState recoveryState = ctx.getBean(StartupRecoveryState.class);
            DeviceRepository deviceRepo = ctx.getBean(DeviceRepository.class);
            UserRepository userRepo = ctx.getBean(UserRepository.class);
            KeyVersionRepository keyRepo = ctx.getBean(KeyVersionRepository.class);
            ResourceRepository resourceRepo = ctx.getBean(ResourceRepository.class);
            RevocationRepository revRepo = ctx.getBean(RevocationRepository.class);
            SimulatedNodeRepository nodeRepo = ctx.getBean(SimulatedNodeRepository.class);
            AuditLogRepository auditRepo = ctx.getBean(AuditLogRepository.class);
            PostQuantumCryptoService crypto = ctx.getBean(PostQuantumCryptoService.class);

            asAdmin();
            String baseBackupId = backupService.createBackup().backupId();
            clearAuth();

            // Obtain real Alice JWT via /api/v1/auth/login
            String aliceLoginBody = mockMvc.perform(post("/api/v1/auth/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(mapper.writeValueAsString(Map.of("username", "alice", "password", "TgTestOnly#Seed!2026"))))
                    .andExpect(status().isOk())
                    .andReturn().getResponse().getContentAsString();
            String aliceJwt = mapper.readTree(aliceLoginBody).get("token").asText();

            // 1. Concurrent live HTTP & CORS preflight requests during active runtime restoreBackup() must get 503 SERVICE_RECOVERING
            CountDownLatch restoreEnteredHook = new CountDownLatch(1);
            CountDownLatch releaseRestore = new CountDownLatch(1);
            backupService.setRestoreCrashHook(new BackupRecoveryService.RestoreCrashHook() {
                @Override
                public void afterKeystorePublishBeforeDbCommit(String restoreId) {
                    restoreEnteredHook.countDown();
                    try {
                        assertTrue(releaseRestore.await(15, TimeUnit.SECONDS));
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        throw new RuntimeException(e);
                    }
                }
            });

            ExecutorService restoreExec = Executors.newSingleThreadExecutor();
            Future<BackupResponse> restoreFuture;
            try {
                restoreFuture = restoreExec.submit(() -> {
                    asAdmin();
                    try {
                        return backupService.restoreBackup(baseBackupId);
                    } finally {
                        clearAuth();
                    }
                });
                assertTrue(restoreEnteredHook.await(15, TimeUnit.SECONDS), "Restore did not enter active recovery window");

                // HTTP requests routed through full configured Spring Security FilterChainProxy (StartupRecoveryGateFilter -> CorsFilter -> JwtAuthenticationFilter)
                var healthRes = mockMvc.perform(get("/api/v1/health"))
                        .andExpect(status().isServiceUnavailable())
                        .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header().string("Retry-After", "5"))
                        .andReturn();
                assertEquals("SERVICE_RECOVERING", mapper.readTree(healthRes.getResponse().getContentAsString()).get("code").asText());

                var corsPreflightRes = mockMvc.perform(
                        org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options("/api/v1/resources")
                                .header("Origin", "http://localhost:5173")
                                .header("Access-Control-Request-Method", "GET")
                                .header("Access-Control-Request-Headers", "Authorization"))
                        .andExpect(status().isServiceUnavailable())
                        .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header().string("Retry-After", "5"))
                        .andReturn();
                assertEquals("SERVICE_RECOVERING", mapper.readTree(corsPreflightRes.getResponse().getContentAsString()).get("code").asText());

                var resourcesRes = mockMvc.perform(get("/api/v1/resources").header("Authorization", "Bearer " + aliceJwt))
                        .andExpect(status().isServiceUnavailable())
                        .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header().string("Retry-After", "5"))
                        .andReturn();
                assertEquals("SERVICE_RECOVERING", mapper.readTree(resourcesRes.getResponse().getContentAsString()).get("code").asText());

                var loginRes = mockMvc.perform(
                        org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post("/api/v1/auth/login")
                                .contentType(org.springframework.http.MediaType.APPLICATION_JSON)
                                .content("{\"username\":\"alice\",\"password\":\"wrong\"}"))
                        .andExpect(status().isServiceUnavailable())
                        .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header().string("Retry-After", "5"))
                        .andReturn();
                assertEquals("SERVICE_RECOVERING", mapper.readTree(loginRes.getResponse().getContentAsString()).get("code").asText());

                // Release restore -> readiness returns and CORS preflight + public/authenticated endpoints succeed again
                releaseRestore.countDown();
                assertEquals("RESTORED", restoreFuture.get(15, TimeUnit.SECONDS).restoreStatus());
                assertTrue(recoveryState.isReady());

                mockMvc.perform(get("/api/v1/health"))
                        .andExpect(status().isOk());

                mockMvc.perform(
                        org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options("/api/v1/resources")
                                .header("Origin", "http://localhost:5173")
                                .header("Access-Control-Request-Method", "GET")
                                .header("Access-Control-Request-Headers", "Authorization"))
                        .andExpect(status().isOk())
                        .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header().string("Access-Control-Allow-Origin", "http://localhost:5173"));

                mockMvc.perform(get("/api/v1/auth/me").header("Authorization", "Bearer " + aliceJwt))
                        .andExpect(status().isOk());
            } finally {
                releaseRestore.countDown();
                backupService.setRestoreCrashHook(null);
                restoreExec.shutdownNow();
            }

            // 2. CORS preflight & authenticated/public HTTP routes remain gated with 503 RECOVERY_FAILED_LOCKED while locked
            asAdmin();
            backupService.setRestoreCrashHook(new BackupRecoveryService.RestoreCrashHook() {
                @Override
                public void afterKeystorePublishBeforeDbCommit(String restoreId) {
                    try {
                        Files.deleteIfExists(journalMgr.resolveRecoveryFile(restoreId + ".keystore.pre"));
                    } catch (Exception e) {
                        throw new RuntimeException(e);
                    }
                    throw new IllegalStateException("Injected runtime failure for CORS lock verification");
                }
            });
            try {
                assertThrows(ServiceUnavailableRecoveryException.class, () -> backupService.restoreBackup(baseBackupId));
            } finally {
                backupService.setRestoreCrashHook(null);
                clearAuth();
            }
            var lockedCorsRes = mockMvc.perform(
                    org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options("/api/v1/resources")
                            .header("Origin", "http://localhost:5173")
                            .header("Access-Control-Request-Method", "GET")
                            .header("Access-Control-Request-Headers", "Authorization"))
                    .andExpect(status().isServiceUnavailable())
                    .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header().string("Retry-After", "5"))
                    .andReturn();
            assertEquals("RECOVERY_FAILED_LOCKED", mapper.readTree(lockedCorsRes.getResponse().getContentAsString()).get("code").asText());

            var lockedHealthRes = mockMvc.perform(get("/api/v1/health"))
                    .andExpect(status().isServiceUnavailable())
                    .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header().string("Retry-After", "5"))
                    .andReturn();
            assertEquals("RECOVERY_FAILED_LOCKED", mapper.readTree(lockedHealthRes.getResponse().getContentAsString()).get("code").asText());

            var lockedResourcesRes = mockMvc.perform(get("/api/v1/resources").header("Authorization", "Bearer " + aliceJwt))
                    .andExpect(status().isServiceUnavailable())
                    .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header().string("Retry-After", "5"))
                    .andReturn();
            assertEquals("RECOVERY_FAILED_LOCKED", mapper.readTree(lockedResourcesRes.getResponse().getContentAsString()).get("code").asText());

            var lockedLoginRes = mockMvc.perform(
                    org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post("/api/v1/auth/login")
                            .contentType(org.springframework.http.MediaType.APPLICATION_JSON)
                            .content("{\"username\":\"alice\",\"password\":\"wrong\"}"))
                    .andExpect(status().isServiceUnavailable())
                    .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header().string("Retry-After", "5"))
                    .andReturn();
            assertEquals("RECOVERY_FAILED_LOCKED", mapper.readTree(lockedLoginRes.getResponse().getContentAsString()).get("code").asText());

            mockMvc.perform(post("/api/v1/backups/" + baseBackupId + "/restore"))
                    .andExpect(status().isServiceUnavailable())
                    .andExpect(jsonPath("$.code").value("RECOVERY_FAILED_LOCKED"));

            // Out-of-band verified recovery unlocks
            asAdmin();
            assertEquals("RESTORED", backupService.restoreBackup(baseBackupId).restoreStatus());
            clearAuth();

            // 3. Multiple key aliases with independent version histories + strict no cross-alias fallback
            assertThrows(ResourceNotFoundException.class, () -> keyService.getActiveCommittedKey("nonexistent-alias"));

            asAdmin();
            KeyVersionResponse secV1Prep = keyService.prepareKey("secondary-archive-key", 60);
            keyService.acknowledgeKey(secV1Prep.id(), null);
            keyService.commitKey(secV1Prep.id());
            KeyVersionEntity secV1Entity = keyRepo.findByKeyAliasAndVersionNumber("secondary-archive-key", 1).orElseThrow();

            // Create resource bound specifically to secondary-archive-key:v1
            UserEntity alice = userRepo.findByUsername("alice").orElseThrow();
            byte[] secV1Dek = keyService.loadDek(secV1Entity);
            String archiveAad = "resource=archive-alice;owner=alice";
            PostQuantumCryptoService.AesGcmPayload archEnc = crypto.encryptAes256Gcm(secV1Dek, "Secondary Alias Secret Body", archiveAad);
            crypto.zeroize(secV1Dek);
            ResourceEntity archRes = new ResourceEntity();
            archRes.setResourceKey("archive-alice");
            archRes.setTitle("Alice Secondary Archive");
            archRes.setOwner(alice);
            archRes.setAllowedServices("portal,vault");
            archRes.setClassification("CONFIDENTIAL");
            archRes.setContentCiphertextB64(archEnc.ciphertextB64());
            archRes.setContentIvB64(archEnc.ivB64());
            archRes.setContentAad(archiveAad);
            archRes.setActiveKeyVersion(secV1Entity);
            resourceRepo.saveAndFlush(archRes);

            // Advance primary key to v2 & v3 BEFORE taking bakMulti (so primary=3 > secondary=1)
            for (int i = 0; i < 2; i++) {
                KeyVersionResponse pPrep = keyService.prepareKey(KeyManagementService.DEFAULT_ALIAS, 60);
                keyService.acknowledgeKey(pPrep.id(), null);
                keyService.commitKey(pPrep.id());
            }
            assertEquals(3, keyService.getActiveCommittedKey(KeyManagementService.DEFAULT_ALIAS).getVersionNumber());
            String multiAliasBackupId = backupService.createBackup().backupId();

            // AFTER bakMulti: rotate secondary-archive-key v1 -> v2 (still <= primary v3!) AND introduce brand-new analytics-key v1 (1 <= 3!)
            KeyVersionResponse secV2Prep = keyService.prepareKey("secondary-archive-key", 60);
            keyService.acknowledgeKey(secV2Prep.id(), null);
            KeyVersionResponse secV2Commit = keyService.commitKey(secV2Prep.id());
            assertEquals(2, secV2Commit.versionNumber());

            KeyVersionResponse anaV1Prep = keyService.prepareKey("analytics-key", 60);
            keyService.acknowledgeKey(anaV1Prep.id(), null);
            keyService.commitKey(anaV1Prep.id());

            // Corrupt archive-alice in live DB and delete secondary-archive-key:v1 DEK from live keystore
            ResourceEntity corruptArch = resourceRepo.findByResourceKey("archive-alice").orElseThrow();
            corruptArch.setContentCiphertextB64(Base64.getEncoder().encodeToString("corrupt-arch".getBytes(StandardCharsets.UTF_8)));
            resourceRepo.saveAndFlush(corruptArch);
            assertTrue(ks.eraseIfPresent(KeyManagementService.dekSecretId("secondary-archive-key", 1)));

            // Restore bakMulti -> MUST keep secondary-archive-key:v2 & analytics-key:v1, recover secondary:v1, and re-wrap archive-alice to secondary:v2!
            assertEquals("RESTORED", backupService.restoreBackup(multiAliasBackupId).restoreStatus());
            assertTrue(ks.contains(KeyManagementService.dekSecretId("secondary-archive-key", 1)));
            assertTrue(ks.contains(KeyManagementService.dekSecretId("secondary-archive-key", 2)));
            assertTrue(ks.contains(KeyManagementService.dekSecretId("analytics-key", 1)));

            ResourceEntity restoredArch = resourceRepo.findByResourceKey("archive-alice").orElseThrow();
            assertEquals("secondary-archive-key", restoredArch.getActiveKeyVersion().getKeyAlias());
            assertEquals(2, restoredArch.getActiveKeyVersion().getVersionNumber());
            clearAuth();
            asUser("alice");
            AccessCheckResponse archAccess = accessService.checkAccess(new AccessCheckRequest(
                    null, false, null, "portal", "vault", "archive-alice", "read",
                    "node-alpha", null, false, null, null, "sub4-multi-alias-read"));
            assertEquals("ALLOW", archAccess.decision());
            assertEquals("Secondary Alias Secret Body", archAccess.body());
            assertEquals(2, archAccess.keyVersionUsed());
            clearAuth();

            // 4. Backup-driven revocation invalidating existing JWTs & recording RevocationEntity / node propagation
            asAdmin();
            DeviceResponse bobExtra = deviceService.enrolDevice(new DeviceEnrolRequest("bob", "Bob Backup Revoke Target", null));
            deviceService.revokeDevice(bobExtra.id(), "Compromised before backup");
            String revokedDeviceBackupId = backupService.createBackup().backupId();
            clearAuth();

            // Simulate pre-revocation live DB state (device ACTIVE, bob tv=0, login fresh bobJwt with tv=0)
            DeviceEntity targetDev = deviceRepo.findByDeviceUid(bobExtra.deviceUid()).orElseThrow();
            targetDev.setStatus("ACTIVE");
            targetDev.setRevokedAt(null);
            deviceRepo.saveAndFlush(targetDev);
            UserEntity bobUser = userRepo.findByUsername("bob").orElseThrow();
            bobUser.setTokenVersion(0L);
            userRepo.saveAndFlush(bobUser);

            String bobPreRestoreLogin = mockMvc.perform(post("/api/v1/auth/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(mapper.writeValueAsString(Map.of("username", "bob", "password", "TgTestOnly#Seed!2026"))))
                    .andExpect(status().isOk())
                    .andReturn().getResponse().getContentAsString();
            String bobJwt = mapper.readTree(bobPreRestoreLogin).get("token").asText();
            mockMvc.perform(get("/api/v1/auth/me").header("Authorization", "Bearer " + bobJwt))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.username").value("bob"));

            long revCountBefore = revRepo.count();
            long auditRevBefore = auditRepo.findAllByOrderBySeqNumberDesc().stream()
                    .filter(a -> "DEVICE_REVOKED".equals(a.getAction()) && bobExtra.deviceUid().equals(a.getResource()))
                    .count();

            // Restore backup where targetDev is REVOKED -> must revoke device, bump tokenVersion, add RevocationEntity, update nodes, & reject bobJwt!
            asAdmin();
            assertEquals("RESTORED", backupService.restoreBackup(revokedDeviceBackupId).restoreStatus());
            clearAuth();

            assertEquals("REVOKED", deviceRepo.findByDeviceUid(bobExtra.deviceUid()).orElseThrow().getStatus());
            assertTrue(userRepo.findByUsername("bob").orElseThrow().getTokenVersion() > 0L);
            assertEquals(revCountBefore + 1, revRepo.count());
            long latestRevVer = revRepo.findTopByOrderByRevocationVersionDesc().orElseThrow().getRevocationVersion();
            assertTrue(nodeRepo.findAllByOrderByIdAsc().stream()
                    .allMatch(n -> n.getCurrentRevocationVersion() >= latestRevVer));
            assertEquals(auditRevBefore + 1, auditRepo.findAllByOrderBySeqNumberDesc().stream()
                    .filter(a -> "DEVICE_REVOKED".equals(a.getAction()) && bobExtra.deviceUid().equals(a.getResource()))
                    .count());

            mockMvc.perform(get("/api/v1/auth/me").header("Authorization", "Bearer " + bobJwt))
                    .andExpect(status().isUnauthorized());
        } finally {
            clearAuth();
        }
    }

    private static boolean hasAnyJournalOrArtifact(Path recoveryDir) {
        try (var s = Files.list(recoveryDir)) {
            return s.anyMatch(p -> !p.getFileName().toString().startsWith("."));
        } catch (Exception e) {
            return false;
        }
    }

    private byte[] replaceKeystoreEntryWithTempStore(
            Path baseDir,
            org.springframework.core.env.Environment env,
            byte[] origRawKs,
            String targetKeyId,
            byte[] newSecret
    ) throws Exception {
        Path tmpKs = baseDir.resolve("forge-" + UUID.randomUUID() + ".json");
        Path liveKek = baseDir.resolve("sub1-ks.json.kek");
        Path tmpKek = tmpKs.resolveSibling(tmpKs.getFileName().toString() + ".kek");
        Files.copy(liveKek, tmpKek, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        try {
            ProtectedKeyStore forgedStore = new ProtectedKeyStore(tmpKs.toString(), env, "");
            forgedStore.init();
            forgedStore.storeSecret(targetKeyId, newSecret);
            Map<String, String> forgedEntries = new ObjectMapper().readValue(Files.readAllBytes(tmpKs), new TypeReference<>() {});
            Map<String, String> baseMap = new ObjectMapper().readValue(origRawKs, new TypeReference<>() {});
            baseMap.put(targetKeyId, forgedEntries.get(targetKeyId));
            return new ObjectMapper().writerWithDefaultPrettyPrinter().writeValueAsBytes(baseMap);
        } finally {
            Files.deleteIfExists(tmpKek);
            Files.deleteIfExists(tmpKs);
        }
    }

    private void resignEnvelope(
            KeyBackupVerifier verifier,
            BackupRecordEntity record,
            String snapshotJson,
            byte[] rawKsBytes,
            Path envPath,
            ObjectMapper mapper
    ) throws Exception {
        String payloadSha = HashUtil.sha256Hex(snapshotJson);
        String ksSha = HashUtil.sha256Hex(rawKsBytes);
        String ksB64 = Base64.getEncoder().encodeToString(rawKsBytes);
        try (var key = verifier.activeSigningKey()) {
            record.setPayloadSnapshotJson(snapshotJson);
            record.setChecksumSha256(payloadSha);
            record.setKeystoreBackupSha256(ksSha);
            record.setAuthMode(key.authMode());
            record.setAuthKeyId(key.authKeyId());
            record.setHmacSha256(verifier.computeSnapshotHmac(
                    key, record.getBackupId(), record.getKeyVersionNumber(), record.getRevocationVersion(),
                    payloadSha, record.getKeystoreBackupFile(), ksSha, snapshotJson));

            String envHmac = verifier.computeKeystoreEnvelopeHmac(key, record.getBackupId(), payloadSha, ksSha, ksB64);
            Map<String, Object> env = new java.util.LinkedHashMap<>();
            env.put("formatVersion", KeyBackupVerifier.KEYSTORE_BACKUP_FORMAT_V2);
            env.put("backupId", record.getBackupId());
            env.put("createdAt", record.getCreatedAt().toString());
            env.put("authMode", key.authMode());
            env.put("authKeyId", key.authKeyId());
            env.put("payloadChecksumSha256", payloadSha);
            env.put("keystoreSha256", ksSha);
            env.put("keystoreContentB64", ksB64);
            env.put("envelopeHmacSha256", envHmac);
            Files.write(envPath, mapper.writerWithDefaultPrettyPrinter().writeValueAsBytes(env));
        }
    }

    private String[] buildArgs(String dbUrl, String keystorePath, String backupAuthKey, String backupVerifyKeys) {
        return new String[]{
                "--spring.profiles.active=local",
                "--server.port=0",
                "--spring.datasource.url=" + dbUrl,
                "--spring.datasource.driver-class-name=org.h2.Driver",
                "--spring.datasource.username=sa",
                "--spring.datasource.password=",
                "--spring.jpa.hibernate.ddl-auto=update",
                "--trustguard.keystore.path=" + keystorePath,
                "--trustguard.demo.seed-enabled=true",
                "--trustguard.demo.password=TgTestOnly#Seed!2026",
                "--trustguard.backup.auth-key=" + backupAuthKey,
                "--trustguard.backup.verify-keys=" + backupVerifyKeys
        };
    }

    private static void asAdmin() {
        setAuth("admin", "ROLE_ADMIN");
    }

    private static void asUser(String username) {
        setAuth(username, "ROLE_USER");
    }

    private static void setAuth(String username, String role) {
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(username, null, List.of(new SimpleGrantedAuthority(role)))
        );
    }

    private static void clearAuth() {
        SecurityContextHolder.clearContext();
        TestSecurityContextHolder.clearContext();
    }

    // -------------------------------------------------------------------------
    // Priority 1 regression tests — restore recovery completion consistency
    // -------------------------------------------------------------------------

    /**
     * Test 1: When a failure occurs after journal cleanup (activeJournalCleaned=true)
     * but before the post-recovery steps complete, the service must transition to
     * RECOVERY_FAILED_LOCKED, not leave the application in a half-ready state.
     */
    @Test
    void followUp_failureAfterJournalCleanupBeforeEphemeralReconcileTransitionsToFailedLocked() throws Exception {
        String dbUrl = "jdbc:h2:file:" + tempDir.resolve("fu1-db").toAbsolutePath()
                + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE";
        Path ksPath = tempDir.resolve("fu1-ks.json").toAbsolutePath();
        String[] args = buildArgs(dbUrl, ksPath.toString(), "", "");

        clearAuth();
        try (ConfigurableApplicationContext ctx = SpringApplication.run(TrustGuardApplication.class, args)) {
            WebApplicationContext wac = (WebApplicationContext) ctx;
            MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(wac).apply(springSecurity()).build();
            BackupRecoveryService backupService = ctx.getBean(BackupRecoveryService.class);
            StartupRecoveryState recoveryState = ctx.getBean(StartupRecoveryState.class);
            RestoreJournalManager journalMgr = ctx.getBean(RestoreJournalManager.class);

            asAdmin();
            String backupId = backupService.createBackup().backupId();

            // Hook fires after completeAndCleanup() sets activeJournalCleaned=true,
            // before messagingService.reconcileOrphanedEphemeralKeys().
            final String[] capturedRestoreId = {null};
            backupService.setRestoreCrashHook(new BackupRecoveryService.RestoreCrashHook() {
                @Override
                public void afterCleanupBeforeEphemeralReconcile(String restoreId) {
                    capturedRestoreId[0] = restoreId;
                    throw new RuntimeException("Injected failure after journal cleanup, before ephemeral reconcile");
                }
            });
            try {
                ServiceUnavailableRecoveryException lockEx = assertThrows(
                        ServiceUnavailableRecoveryException.class,
                        () -> backupService.restoreBackup(backupId));
                assertEquals("RECOVERY_FAILED_LOCKED", lockEx.getCode(),
                        "Must be RECOVERY_FAILED_LOCKED when post-cleanup finalization fails");
            } finally {
                backupService.setRestoreCrashHook(null);
            }

            assertTrue(recoveryState.isFailedRecoveryLocked(),
                    "Recovery state must be FAILED_LOCKED after post-cleanup failure");

            // The journal was already cleaned — there is no live journal file for this restore.
            // The recovery dir may be empty or contain resolved-failed journals, but NOT the
            // active journal for capturedRestoreId[0].
            if (capturedRestoreId[0] != null && !capturedRestoreId[0].isEmpty()) {
                Path journalPath = journalMgr.resolveJournalPath(capturedRestoreId[0]);
                assertFalse(Files.exists(journalPath),
                        "Active journal must already be cleaned before post-cleanup failure");
            }

            // 503 must be returned for all protected endpoints
            mockMvc.perform(get("/api/v1/health"))
                    .andExpect(status().isServiceUnavailable())
                    .andExpect(jsonPath("$.code").value("RECOVERY_FAILED_LOCKED"));
        } finally {
            clearAuth();
        }
    }

    /**
     * Test 2: When a failure occurs specifically before JWT reload (after ephemeral reconcile),
     * the service must also transition to RECOVERY_FAILED_LOCKED — not silently swallow.
     */
    @Test
    void followUp_jwtReloadFailureDuringPostRecoveryTransitionsToFailedLocked() throws Exception {
        String dbUrl = "jdbc:h2:file:" + tempDir.resolve("fu2-db").toAbsolutePath()
                + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE";
        Path ksPath = tempDir.resolve("fu2-ks.json").toAbsolutePath();
        String[] args = buildArgs(dbUrl, ksPath.toString(), "", "");

        clearAuth();
        try (ConfigurableApplicationContext ctx = SpringApplication.run(TrustGuardApplication.class, args)) {
            WebApplicationContext wac = (WebApplicationContext) ctx;
            MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(wac).apply(springSecurity()).build();
            BackupRecoveryService backupService = ctx.getBean(BackupRecoveryService.class);
            StartupRecoveryState recoveryState = ctx.getBean(StartupRecoveryState.class);

            asAdmin();
            String backupId = backupService.createBackup().backupId();

            // Hook fires after reconcileOrphanedEphemeralKeys(), before jwtService.initializeOrReloadSigningKeyAfterRecovery()
            backupService.setRestoreCrashHook(new BackupRecoveryService.RestoreCrashHook() {
                @Override
                public void afterEphemeralReconcileBeforeJwtReload(String restoreId) {
                    throw new RuntimeException("Injected failure before JWT reload");
                }
            });
            try {
                ServiceUnavailableRecoveryException lockEx = assertThrows(
                        ServiceUnavailableRecoveryException.class,
                        () -> backupService.restoreBackup(backupId));
                assertEquals("RECOVERY_FAILED_LOCKED", lockEx.getCode(),
                        "Must be RECOVERY_FAILED_LOCKED when JWT reload step fails after journal cleanup");
            } finally {
                backupService.setRestoreCrashHook(null);
            }

            assertTrue(recoveryState.isFailedRecoveryLocked(),
                    "Recovery state must be FAILED_LOCKED after JWT reload failure post-cleanup");
            mockMvc.perform(get("/api/v1/health"))
                    .andExpect(status().isServiceUnavailable())
                    .andExpect(jsonPath("$.code").value("RECOVERY_FAILED_LOCKED"));
        } finally {
            clearAuth();
        }
    }

    /**
     * Test 3: A real (non-simulated-crash) Error thrown before the DB commit (committedForward=false)
     * must roll back cleanly, run post-recovery steps, and transition to READY — the Error is
     * re-thrown but the application is NOT left stuck in SERVICE_RECOVERING.
     */
    @Test
    void followUp_realErrorBeforeDbCommitRollsBackAndTransitionsToReady() throws Exception {
        String dbUrl = "jdbc:h2:file:" + tempDir.resolve("fu3-db").toAbsolutePath()
                + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE";
        Path ksPath = tempDir.resolve("fu3-ks.json").toAbsolutePath();
        String[] args = buildArgs(dbUrl, ksPath.toString(), "", "");

        clearAuth();
        try (ConfigurableApplicationContext ctx = SpringApplication.run(TrustGuardApplication.class, args)) {
            WebApplicationContext wac = (WebApplicationContext) ctx;
            MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(wac).apply(springSecurity()).build();
            BackupRecoveryService backupService = ctx.getBean(BackupRecoveryService.class);
            StartupRecoveryState recoveryState = ctx.getBean(StartupRecoveryState.class);
            ProtectedKeyStore ks = ctx.getBean(ProtectedKeyStore.class);
            JwtService jwtService = ctx.getBean(JwtService.class);

            asAdmin();
            String backupId = backupService.createBackup().backupId();

            // Plant a sentinel key to verify the keystore is restored to its pre-restore state
            ks.storeSecret("fu3-sentinel", "sentinel-value".getBytes(StandardCharsets.UTF_8));
            assertTrue(ks.contains("fu3-sentinel"));

            // Inject a real Error subclass (NOT SimulatedProcessCrashError) before DB commit
            backupService.setRestoreCrashHook(new BackupRecoveryService.RestoreCrashHook() {
                @Override
                public void afterKeystorePublishBeforeDbCommit(String restoreId) {
                    // StackOverflowError, OutOfMemoryError etc. are typical real Errors
                    throw new StackOverflowError();
                }
            });
            try {
                // The StackOverflowError must be re-thrown (not swallowed)
                assertThrows(StackOverflowError.class, () -> backupService.restoreBackup(backupId));
            } finally {
                backupService.setRestoreCrashHook(null);
            }

            // After clean rollback: state must be READY, not stuck in SERVICE_RECOVERING or FAILED_LOCKED
            assertTrue(recoveryState.isReady(),
                    "After successful rollback of real Error, recovery state must return to READY");

            // Sentinel key must still be present (keystore rolled back to pre-restore state)
            assertTrue(ks.contains("fu3-sentinel"),
                    "Sentinel key must survive clean Error rollback (keystore restored from .pre)");

            // JWT must still work after recovery
            clearAuth();
            String token = jwtService.generateToken("alice", "USER", 0L).token();
            assertNotNull(token);
            mockMvc.perform(get("/api/v1/auth/me").header("Authorization", "Bearer " + token))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.username").value("alice"));
        } finally {
            clearAuth();
        }
    }

    /**
     * Test 4: Verify that SimulatedProcessCrashError behavior is unchanged — it must still
     * immediately markFailedRecovery and rethrow without attempting rollback or post-recovery steps.
     */
    @Test
    void followUp_simulatedCrashErrorSkipsRollbackAndEntersFailedLocked() throws Exception {
        String dbUrl = "jdbc:h2:file:" + tempDir.resolve("fu4-db").toAbsolutePath()
                + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE";
        Path ksPath = tempDir.resolve("fu4-ks.json").toAbsolutePath();
        String[] args = buildArgs(dbUrl, ksPath.toString(), "", "");

        clearAuth();
        try (ConfigurableApplicationContext ctx = SpringApplication.run(TrustGuardApplication.class, args)) {
            WebApplicationContext wac = (WebApplicationContext) ctx;
            MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(wac).apply(springSecurity()).build();
            BackupRecoveryService backupService = ctx.getBean(BackupRecoveryService.class);
            StartupRecoveryState recoveryState = ctx.getBean(StartupRecoveryState.class);

            asAdmin();
            String backupId = backupService.createBackup().backupId();

            backupService.setRestoreCrashHook(new BackupRecoveryService.RestoreCrashHook() {
                @Override
                public void afterKeystorePublishBeforeDbCommit(String restoreId) {
                    throw new SimulatedProcessCrashError();
                }
            });
            try {
                assertThrows(SimulatedProcessCrashError.class, () -> backupService.restoreBackup(backupId));
            } finally {
                backupService.setRestoreCrashHook(null);
            }

            // SimulatedProcessCrashError path: markFailedRecovery immediately, NO rollback
            assertTrue(recoveryState.isFailedRecoveryLocked(),
                    "SimulatedProcessCrashError must set FAILED_LOCKED immediately");
            mockMvc.perform(get("/api/v1/health"))
                    .andExpect(status().isServiceUnavailable())
                    .andExpect(jsonPath("$.code").value("RECOVERY_FAILED_LOCKED"));
        } finally {
            clearAuth();
        }
    }

    // -------------------------------------------------------------------------
    // Priority 2 regression test — recovery directory inspection fails closed
    // -------------------------------------------------------------------------

    /**
     * Test 5: If the recovery directory exists but is not a real directory (e.g., it has been
     * replaced by a file or symlink), ProtectedKeyStore.init() must throw IllegalStateException
     * rather than silently treating the state as "no pending journals".
     */
    @Test
    void followUp_recoveryDirectoryReplacedByFileFailsKeystoreInit() throws Exception {
        MockEnvironment localEnv = new MockEnvironment();
        localEnv.setActiveProfiles("local");

        Path baseDir = tempDir.resolve("fu5-base");
        Files.createDirectories(baseDir);
        Path ksPath = baseDir.resolve("fu5-ks.json");

        // Normally the keystore dir contains a "recovery/" subdirectory.
        // Replace the "recovery" path with a regular file so isDirectory() returns false
        // but notExists() also returns false — hasPendingRestoreJournals() must throw IOException.
        Path recoverySlot = baseDir.resolve("recovery");
        Files.writeString(recoverySlot, "not-a-directory");
        assertTrue(Files.isRegularFile(recoverySlot), "Pre-condition: recovery slot is a regular file");
        assertFalse(Files.isDirectory(recoverySlot), "Pre-condition: recovery slot is NOT a directory");

        ProtectedKeyStore ks = new ProtectedKeyStore(ksPath.toString(), localEnv, "");
        // init() must fail closed rather than proceed and create a fresh keystore
        IllegalStateException ex = assertThrows(IllegalStateException.class, ks::init,
                "ProtectedKeyStore.init() must throw when recovery directory path is not a directory");
        String msg = ex.getMessage() != null ? ex.getMessage() : "";
        assertTrue(
                msg.contains("initialize protected key store")
                        || msg.contains("invalid") || msg.contains("directory"),
                "Exception message should indicate the initialization failure, got: " + msg);
        assertFalse(Files.exists(ksPath),
                "Keystore file must NOT be created when init() fails closed");
    }

    private static final class SimulatedProcessCrashError extends Error {
    }
}
