package com.trustguard;

import com.trustguard.crypto.PostQuantumCryptoService;
import com.trustguard.crypto.ProtectedKeyStore;
import com.trustguard.dto.AccessCheckRequest;
import com.trustguard.dto.AccessCheckResponse;
import com.trustguard.dto.DeviceEnrolRequest;
import com.trustguard.dto.DeviceResponse;
import com.trustguard.dto.KeyVersionResponse;
import com.trustguard.dto.ReceiveMessageRequest;
import com.trustguard.dto.SecureMessageResponse;
import com.trustguard.dto.SendMessageRequest;
import com.trustguard.messaging.SecureMessagingService;
import com.trustguard.repository.AuditLogRepository;
import com.trustguard.repository.DeviceRepository;
import com.trustguard.repository.SecureMessageRepository;
import com.trustguard.service.AccessControlService;
import com.trustguard.service.DeviceService;
import com.trustguard.service.KeyManagementService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;

import java.nio.file.Path;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Simulates crash/restart recovery across two separate Spring application contexts
 * backed by persistent storage, verifying committed key version and device revocation state survive restart.
 */
class CrashRecoveryIntegrationTest {

    @TempDir
    Path tempDir;

    @Test
    void committedKeyVersionAndRevokedDevicePersistAcrossRestart() {
        String dbUrl = "jdbc:h2:file:" + tempDir.resolve("crash-db").toAbsolutePath() + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE";
        String keystorePath = tempDir.resolve("crash-ks.json").toAbsolutePath().toString();

        String[] commonArgs = new String[]{
                "--spring.profiles.active=local",
                "--server.port=0",
                "--spring.datasource.url=" + dbUrl,
                "--spring.datasource.driver-class-name=org.h2.Driver",
                "--spring.datasource.username=sa",
                "--spring.datasource.password=",
                "--spring.jpa.hibernate.ddl-auto=update",
                "--trustguard.keystore.path=" + keystorePath,
                "--trustguard.demo.seed-enabled=true"
        };

        int rotatedVersion;
        String revokedDeviceUid;

        // Phase 1: Start instance, rotate key to v2, revoke a device, then stop context (crash/restart)
        try (ConfigurableApplicationContext ctx1 = SpringApplication.run(TrustGuardApplication.class, commonArgs)) {
            SecurityContextHolder.getContext().setAuthentication(
                    new UsernamePasswordAuthenticationToken("admin", null, List.of(new SimpleGrantedAuthority("ROLE_ADMIN")))
            );

            KeyManagementService keyService = ctx1.getBean(KeyManagementService.class);
            DeviceService deviceService = ctx1.getBean(DeviceService.class);

            KeyVersionResponse prep = keyService.prepareKey("trustguard-data-key", 0);
            keyService.acknowledgeKey(prep.id(), null);
            KeyVersionResponse committed = keyService.commitKey(prep.id());
            rotatedVersion = committed.versionNumber();
            assertTrue(rotatedVersion >= 2);

            DeviceResponse enrolled = deviceService.enrolDevice(new DeviceEnrolRequest("alice", "Alice Crash Test Device", null));
            revokedDeviceUid = enrolled.deviceUid();
            deviceService.revokeDevice(enrolled.id(), "Crash recovery persistence verification");
        } finally {
            SecurityContextHolder.clearContext();
        }

        // Phase 2: Restart fresh application context against same persisted DB & keystore
        try (ConfigurableApplicationContext ctx2 = SpringApplication.run(TrustGuardApplication.class, commonArgs)) {
            SecurityContextHolder.getContext().setAuthentication(
                    new UsernamePasswordAuthenticationToken("admin", null, List.of(new SimpleGrantedAuthority("ROLE_ADMIN")))
            );
            KeyManagementService keyService = ctx2.getBean(KeyManagementService.class);
            DeviceService deviceService = ctx2.getBean(DeviceService.class);

            assertEquals(rotatedVersion, keyService.getActiveCommittedKey().getVersionNumber());
            assertTrue(deviceService.getLatestRevocationVersion() >= 1L);

            DeviceResponse reloaded = deviceService.listDevices().stream()
                    .filter(d -> d.deviceUid().equals(revokedDeviceUid))
                    .findFirst()
                    .orElseThrow();
            assertEquals("REVOKED", reloaded.status());
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    @Test
    void uncommittedRotationRevertsSafelyAcrossCrashRestartLeavingV1Active() {
        String dbUrl = "jdbc:h2:file:" + tempDir.resolve("uncommitted-db").toAbsolutePath() + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE";
        String keystorePath = tempDir.resolve("uncommitted-ks.json").toAbsolutePath().toString();

        String[] commonArgs = new String[]{
                "--spring.profiles.active=local",
                "--server.port=0",
                "--spring.datasource.url=" + dbUrl,
                "--spring.datasource.driver-class-name=org.h2.Driver",
                "--spring.datasource.username=sa",
                "--spring.datasource.password=",
                "--spring.jpa.hibernate.ddl-auto=update",
                "--trustguard.keystore.path=" + keystorePath,
                "--trustguard.demo.seed-enabled=true"
        };

        int preparedUncommittedVersion;

        // Phase 1: Prepare key v2 without committing (simulating crash mid-rotation)
        try (ConfigurableApplicationContext ctx1 = SpringApplication.run(TrustGuardApplication.class, commonArgs)) {
            SecurityContextHolder.getContext().setAuthentication(
                    new UsernamePasswordAuthenticationToken("admin", null, List.of(new SimpleGrantedAuthority("ROLE_ADMIN")))
            );

            KeyManagementService keyService = ctx1.getBean(KeyManagementService.class);
            assertEquals(1, keyService.getActiveCommittedKey().getVersionNumber());

            KeyVersionResponse prepared = keyService.prepareKey("trustguard-data-key", 0);
            preparedUncommittedVersion = prepared.versionNumber();
            assertEquals(2, preparedUncommittedVersion);
            assertEquals("DISTRIBUTED", prepared.status());
            assertEquals(1, keyService.getActiveCommittedKey().getVersionNumber());
        } finally {
            SecurityContextHolder.clearContext();
        }

        // Phase 2: Restart against same persisted DB & keystore -> v1 remains active committed key, v2 rejected
        try (ConfigurableApplicationContext ctx2 = SpringApplication.run(TrustGuardApplication.class, commonArgs)) {
            SecurityContextHolder.getContext().setAuthentication(
                    new UsernamePasswordAuthenticationToken("admin", null, List.of(new SimpleGrantedAuthority("ROLE_ADMIN")))
            );
            KeyManagementService keyService = ctx2.getBean(KeyManagementService.class);
            assertEquals(1, keyService.getActiveCommittedKey().getVersionNumber());

            SecurityContextHolder.getContext().setAuthentication(
                    new UsernamePasswordAuthenticationToken("alice", null, List.of(new SimpleGrantedAuthority("ROLE_USER")))
            );
            AccessControlService accessService = ctx2.getBean(AccessControlService.class);

            AccessCheckResponse uncommittedAttempt = accessService.checkAccess(new AccessCheckRequest(
                    null, false, null, "portal", "vault", "brief-alice", "read",
                    "node-alpha", preparedUncommittedVersion, false, null, null, "crash-uncommitted-v2"
            ));
            assertEquals("DENY", uncommittedAttempt.decision());
            assertTrue(uncommittedAttempt.reason().toLowerCase().contains("not yet committed"));

            AccessCheckResponse v1Read = accessService.checkAccess(new AccessCheckRequest(
                    null, false, null, "portal", "vault", "brief-alice", "read",
                    "node-alpha", 1, false, null, null, "crash-v1-fallback"
            ));
            assertEquals("ALLOW", v1Read.decision());
            assertEquals(1, v1Read.keyVersionUsed());
            assertNotNull(v1Read.body());
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    @Test
    void startupReconciliationErasesOrphanedEphemeralKeysWithoutMessageRowBeforeHttpAndPreservesActiveSent() {
        String dbUrl = "jdbc:h2:file:" + tempDir.resolve("orphan-eph-db").toAbsolutePath() + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE";
        String keystorePath = tempDir.resolve("orphan-eph-ks.json").toAbsolutePath().toString();

        String[] commonArgs = new String[]{
                "--spring.profiles.active=local",
                "--server.port=0",
                "--spring.datasource.url=" + dbUrl,
                "--spring.datasource.driver-class-name=org.h2.Driver",
                "--spring.datasource.username=sa",
                "--spring.datasource.password=",
                "--spring.jpa.hibernate.ddl-auto=update",
                "--trustguard.keystore.path=" + keystorePath,
                "--trustguard.demo.seed-enabled=true"
        };

        String activeSentMsgId = "crash-active-" + UUID.randomUUID().toString().substring(0, 8);
        String crashedPreCommitMsgId = "crash-pretx-" + UUID.randomUUID().toString().substring(0, 8);
        String danglingNoSuffixKey = "eph-dangling-orphan";

        // Phase 1: Send one valid pending message (committed to DB + keystore), then simulate a process crash
        // after keystore persistence of another ephemeral key BEFORE its message DB transaction committed.
        try (ConfigurableApplicationContext ctx1 = SpringApplication.run(TrustGuardApplication.class, commonArgs)) {
            SecurityContextHolder.getContext().setAuthentication(
                    new UsernamePasswordAuthenticationToken("alice", null, List.of(new SimpleGrantedAuthority("ROLE_USER")))
            );
            SecureMessagingService msgService = ctx1.getBean(SecureMessagingService.class);
            DeviceRepository devRepo = ctx1.getBean(DeviceRepository.class);
            ProtectedKeyStore ks = ctx1.getBean(ProtectedKeyStore.class);
            PostQuantumCryptoService crypto = ctx1.getBean(PostQuantumCryptoService.class);

            long aliceDevId = devRepo.findFirstByOwnerUsernameAndStatusOrderByEnrolledAtDesc("alice", "ACTIVE")
                    .orElseThrow().getId();
            long bobDevId = devRepo.findFirstByOwnerUsernameAndStatusOrderByEnrolledAtDesc("bob", "ACTIVE")
                    .orElseThrow().getId();

            SecureMessageResponse sent = msgService.sendMessage(new SendMessageRequest(
                    "bob", aliceDevId, bobDevId, "Unexpired pending secret", activeSentMsgId, false, false
            ));
            assertEquals("SENT", sent.status());

            // Simulate process crash right after keystore.storeSecret(...) BEFORE DB transaction commit
            PostQuantumCryptoService.RawKeyPair crashedEph = crypto.generateMlKem768KeyPair();
            try {
                ks.storeSecret("eph-" + crashedPreCommitMsgId + "-priv", crashedEph.privateKey());
                ks.storeSecret(danglingNoSuffixKey, new byte[]{1, 2, 3, 4, 5, 6, 7, 8});
            } finally {
                crypto.zeroize(crashedEph.privateKey());
            }
            assertTrue(ctx1.getBean(SecureMessageRepository.class).findByMessageId(crashedPreCommitMsgId).isEmpty());
            assertTrue(ks.contains("eph-" + crashedPreCommitMsgId + "-priv"));
        } finally {
            SecurityContextHolder.clearContext();
        }

        // Phase 2: Fresh startup automatically cleans orphaned eph-* keys without DB rows BEFORE opening HTTP traffic,
        // while leaving valid unexpired SENT messages completely intact and decryptable.
        try (ConfigurableApplicationContext ctx2 = SpringApplication.run(TrustGuardApplication.class, commonArgs)) {
            ProtectedKeyStore ks2 = ctx2.getBean(ProtectedKeyStore.class);
            AuditLogRepository auditRepo = ctx2.getBean(AuditLogRepository.class);
            SecureMessagingService msgService2 = ctx2.getBean(SecureMessagingService.class);

            assertFalse(ks2.contains("eph-" + crashedPreCommitMsgId + "-priv"));
            assertFalse(ks2.contains(danglingNoSuffixKey));
            assertTrue(ks2.contains("eph-" + activeSentMsgId + "-priv"));
            assertTrue(auditRepo.findAllByOrderBySeqNumberDesc().stream()
                    .anyMatch(a -> "ORPHANED_EPHEMERAL_KEY_RECONCILED".equals(a.getAction())
                            && crashedPreCommitMsgId.equals(a.getResource())));

            SecurityContextHolder.getContext().setAuthentication(
                    new UsernamePasswordAuthenticationToken("bob", null, List.of(new SimpleGrantedAuthority("ROLE_USER")))
            );
            SecureMessageResponse delivered = msgService2.receiveMessage(
                    activeSentMsgId,
                    new ReceiveMessageRequest("bob", null)
            );
            assertEquals("DELIVERED", delivered.status());
            assertEquals("Unexpired pending secret", delivered.decryptedPlaintext());
            assertFalse(ks2.contains("eph-" + activeSentMsgId + "-priv"));
        } finally {
            SecurityContextHolder.clearContext();
        }
    }
}
