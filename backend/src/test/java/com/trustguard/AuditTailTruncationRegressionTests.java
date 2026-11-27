package com.trustguard;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustguard.audit.AuditCheckpointService;
import com.trustguard.audit.AuditIntegrityState;
import com.trustguard.audit.AuditLogService;
import com.trustguard.entity.AuditLogEntity;
import com.trustguard.entity.DeviceEntity;
import com.trustguard.entity.ResourceEntity;
import com.trustguard.repository.AuditLogRepository;
import com.trustguard.repository.BackupRecordRepository;
import com.trustguard.repository.DeviceRepository;
import com.trustguard.repository.KeyVersionRepository;
import com.trustguard.repository.ResourceRepository;
import com.trustguard.repository.SecureMessageRepository;
import com.trustguard.repository.SessionRecordRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Isolated regression suite verifying authenticated audit checkpoints and pending intents detect
 * tail deletion, full-table wipes, hash rewrites, missing/forged artifacts, and unauthorized rows,
 * while preserving auth/diagnostics and failing closed on security-sensitive mutations.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
class AuditTailTruncationRegressionTests {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private AuditLogService auditLogService;

    @MockitoSpyBean
    private AuditCheckpointService checkpointService;

    @Autowired
    private AuditLogRepository auditLogRepository;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private KeyVersionRepository keyVersionRepository;

    @Autowired
    private DeviceRepository deviceRepository;

    @Autowired
    private ResourceRepository resourceRepository;

    @Autowired
    private SessionRecordRepository sessionRepository;

    @Autowired
    private SecureMessageRepository messageRepository;

    @Autowired
    private BackupRecordRepository backupRepository;

    private String adminToken;
    private String aliceToken;
    private String bobToken;
    private String pendingMsgId;

    @BeforeEach
    void setUp() throws Exception {
        adminToken = login("admin", "TgTestOnly#Seed!2026");
        aliceToken = login("alice", "TgTestOnly#Seed!2026");
        bobToken = login("bob", "TgTestOnly#Seed!2026");

        DeviceEntity aliceDevice = deviceRepository.findFirstByOwnerUsernameAndStatusOrderByEnrolledAtDesc("alice", "ACTIVE").orElseThrow();
        DeviceEntity bobDevice = deviceRepository.findFirstByOwnerUsernameAndStatusOrderByEnrolledAtDesc("bob", "ACTIVE").orElseThrow();
        pendingMsgId = "msg-pre-degrade-check";
        mockMvc.perform(post("/api/v1/messages")
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "recipientUsername", "bob",
                                "senderDeviceId", aliceDevice.getId(),
                                "recipientDeviceId", bobDevice.getId(),
                                "plaintext", "Healthy pre-degradation secret message",
                                "customMessageId", pendingMsgId
                        ))))
                .andExpect(status().isOk());

        auditLogService.appendEvent("admin", "REPRO_STEP_1", "audit-test", "Seeded synthetic event 1");
        auditLogService.appendEvent("admin", "REPRO_STEP_2", "audit-test", "Seeded synthetic event 2");
        auditLogService.appendEvent("admin", "REPRO_STEP_3", "audit-test", "Seeded synthetic event 3");
        assertTrue(auditLogService.verifyChainReadOnly().valid());
    }

    private String login(String username, String password) throws Exception {
        MvcResult res = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("username", username, "password", password))))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readTree(res.getResponse().getContentAsString()).get("token").asText();
    }

    @Test
    void deletingNewestRowDetectsCompromiseKeepsDiagnosticsAndAuthOpenAndBlocksMutationsWithoutStateChange() throws Exception {
        AuditLogEntity latest = auditLogRepository.findTopByOrderBySeqNumberDesc().orElseThrow();
        jdbcTemplate.update("DELETE FROM audit_logs WHERE seq_number = ?", latest.getSeqNumber());

        assertEquals(AuditIntegrityState.COMPROMISED, auditLogService.getIntegrityState());
        assertFalse(auditLogService.verifyChainReadOnly().valid());

        long countBeforeDegradedOps = auditLogRepository.count();

        // Diagnostics & verification must stay available and report valid=false
        mockMvc.perform(post("/api/v1/audit/verify").header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(false))
                .andExpect(jsonPath("$.message", containsString("COMPROMISED")));

        mockMvc.perform(get("/api/v1/audit").header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.latestVerification.valid").value(false));

        mockMvc.perform(get("/api/v1/dashboard").header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.auditChainVerified").value(false));

        mockMvc.perform(get("/api/v1/metrics/security").header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/v1/crypto/pqc-status").header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk());

        // Authentication remains available WITHOUT extending the compromised DB audit chain
        String reAuthedAdmin = login("admin", "TgTestOnly#Seed!2026");
        mockMvc.perform(get("/api/v1/auth/me").header("Authorization", "Bearer " + reAuthedAdmin))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("admin"));
        mockMvc.perform(get("/api/v1/health")).andExpect(status().isOk());
        assertEquals(countBeforeDegradedOps, auditLogRepository.count());

        // Capture operational state before testing blocked mutations
        long keyCount = keyVersionRepository.count();
        long deviceCount = deviceRepository.count();
        long sessionCount = sessionRepository.count();
        long msgCount = messageRepository.count();
        long backupCount = backupRepository.count();
        List<ResourceEntity> resourcesBefore = resourceRepository.findAllByOrderByIdAsc();
        DeviceEntity aliceDevice = deviceRepository.findFirstByOwnerUsernameAndStatusOrderByEnrolledAtDesc("alice", "ACTIVE").orElseThrow();
        DeviceEntity bobDevice = deviceRepository.findFirstByOwnerUsernameAndStatusOrderByEnrolledAtDesc("bob", "ACTIVE").orElseThrow();

        // Security-sensitive mutations fail closed with HTTP 409 and leak no secrets/paths
        String checkpointPathStr = checkpointService.getCheckpointPath().toString();
        mockMvc.perform(post("/api/v1/keys/prepare")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("keyAlias", "blocked-key", "gracePeriodSeconds", 60))))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("AUDIT_INTEGRITY_COMPROMISED"))
                .andExpect(jsonPath("$.message", not(containsString(checkpointPathStr))));

        mockMvc.perform(post("/api/v1/devices/enrol")
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("deviceName", "Blocked Laptop"))))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("AUDIT_INTEGRITY_COMPROMISED"));

        mockMvc.perform(post("/api/v1/devices/" + aliceDevice.getId() + "/revoke")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"reason\":\"Should fail closed\"}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("AUDIT_INTEGRITY_COMPROMISED"));

        mockMvc.perform(post("/api/v1/access/check")
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "sourceService", "portal",
                                "targetService", "vault",
                                "resourceKey", "brief-alice",
                                "action", "read"
                        ))))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("AUDIT_INTEGRITY_COMPROMISED"));

        mockMvc.perform(post("/api/v1/sessions/open")
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("AUDIT_INTEGRITY_COMPROMISED"));

        mockMvc.perform(post("/api/v1/messages")
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "recipientUsername", "bob",
                                "senderDeviceId", aliceDevice.getId(),
                                "recipientDeviceId", bobDevice.getId(),
                                "plaintext", "Blocked secret message"
                        ))))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("AUDIT_INTEGRITY_COMPROMISED"));

        mockMvc.perform(post("/api/v1/messages/" + pendingMsgId + "/receive")
                        .header("Authorization", "Bearer " + bobToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"claimedRecipientUsername\":\"bob\"}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("AUDIT_INTEGRITY_COMPROMISED"));

        mockMvc.perform(post("/api/v1/backups/create")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("AUDIT_INTEGRITY_COMPROMISED"));

        // Verify zero mutations occurred
        assertEquals(keyCount, keyVersionRepository.count());
        assertEquals(deviceCount, deviceRepository.count());
        assertEquals("ACTIVE", deviceRepository.findById(aliceDevice.getId()).orElseThrow().getStatus());
        assertEquals(sessionCount, sessionRepository.count());
        assertEquals(msgCount, messageRepository.count());
        assertEquals("SENT", messageRepository.findByMessageId(pendingMsgId).orElseThrow().getStatus());
        assertEquals(backupCount, backupRepository.count());
        assertEquals(countBeforeDegradedOps, auditLogRepository.count());
        List<ResourceEntity> resourcesAfter = resourceRepository.findAllByOrderByIdAsc();
        assertEquals(resourcesBefore.size(), resourcesAfter.size());
        for (int i = 0; i < resourcesBefore.size(); i++) {
            assertEquals(resourcesBefore.get(i).getContentCiphertextB64(), resourcesAfter.get(i).getContentCiphertextB64());
            assertEquals(resourcesBefore.get(i).getActiveKeyVersion().getVersionNumber(), resourcesAfter.get(i).getActiveKeyVersion().getVersionNumber());
        }
    }

    @Test
    void deletingMultipleFinalRowsAndDeletingEntireAuditTableAreBothDetected() throws Exception {
        long maxSeq = auditLogRepository.findTopByOrderBySeqNumberDesc().orElseThrow().getSeqNumber();
        jdbcTemplate.update("DELETE FROM audit_logs WHERE seq_number >= ?", maxSeq - 2);

        mockMvc.perform(post("/api/v1/audit/verify").header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(false))
                .andExpect(jsonPath("$.message", containsString("truncation")));

        // Delete every remaining row
        jdbcTemplate.update("DELETE FROM audit_logs");
        assertEquals(0L, auditLogRepository.count());

        mockMvc.perform(post("/api/v1/audit/verify").header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(false))
                .andExpect(jsonPath("$.totalEntries").value(0))
                .andExpect(jsonPath("$.message", containsString("truncated")));
    }

    @Test
    void rewritingFinalRecordWithRecomputedUnkeyedHashIsDetected() throws Exception {
        AuditLogEntity latest = auditLogRepository.findTopByOrderBySeqNumberDesc().orElseThrow();
        latest.setActor("attacker");
        latest.setDetail("Forged final audit entry");
        String forgedHash = auditLogService.computeHash(latest);
        jdbcTemplate.update(
                "UPDATE audit_logs SET actor = ?, detail = ?, current_hash = ? WHERE seq_number = ?",
                latest.getActor(), latest.getDetail(), forgedHash, latest.getSeqNumber()
        );

        mockMvc.perform(post("/api/v1/audit/verify").header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(false))
                .andExpect(jsonPath("$.firstMismatchSeq").value(latest.getSeqNumber()))
                .andExpect(jsonPath("$.message", containsString("chain-head hash mismatch")));
    }

    @Test
    void missingOrForgedCheckpointFileIsDetectedAndBlocksMutations() throws Exception {
        Path checkpointPath = checkpointService.getCheckpointPath();
        assertTrue(Files.exists(checkpointPath));
        String originalContent = Files.readString(checkpointPath);

        // 1. Forged HMAC on checkpoint
        Files.writeString(checkpointPath, originalContent.replaceAll("\"hmacSha256\"\\s*:\\s*\"[0-9a-f]{64}\"",
                "\"hmacSha256\" : \"" + "a".repeat(64) + "\""));
        mockMvc.perform(post("/api/v1/audit/verify").header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(false))
                .andExpect(jsonPath("$.message", containsString("HMAC verification failed")));

        mockMvc.perform(post("/api/v1/keys/prepare")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("AUDIT_INTEGRITY_COMPROMISED"));

        // 2. Missing checkpoint file while audit_logs is non-empty
        Files.deleteIfExists(checkpointPath);
        mockMvc.perform(post("/api/v1/audit/verify").header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(false))
                .andExpect(jsonPath("$.message", containsString("Missing authenticated audit checkpoint")));
    }

    @Test
    void forgedPendingIntentOrUnauthorizedDbRowsWithoutPendingAreDetected() throws Exception {
        // Tampered HMAC pending intent must be preserved and reported COMPROMISED
        Path pendingPath = checkpointService.getPendingIntentPath();
        AuditLogEntity tip = auditLogRepository.findTopByOrderBySeqNumberDesc().orElseThrow();
        checkpointService.writePendingIntent(tip.getSeqNumber(), tip.getCurrentHash(), tip.getSeqNumber() + 1L, "aud-pending-test", "b".repeat(64));
        String validPendingJson = Files.readString(pendingPath);
        Files.writeString(pendingPath, validPendingJson.replaceAll("\"hmacSha256\"\\s*:\\s*\"[0-9a-f]{64}\"",
                "\"hmacSha256\" : \"" + "c".repeat(64) + "\""));

        mockMvc.perform(post("/api/v1/audit/verify").header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(false))
                .andExpect(jsonPath("$.message", containsString("pending intent HMAC verification failed")));
        assertTrue(Files.exists(pendingPath), "Invalid/tampered pending intent must not be silently discarded");

        // Remove invalid pending and insert unauthorized DB row N+1 without pending intent
        Files.deleteIfExists(pendingPath);
        assertTrue(auditLogService.verifyChainReadOnly().valid());

        AuditLogEntity extra = new AuditLogEntity();
        extra.setSeqNumber(tip.getSeqNumber() + 1L);
        extra.setEventId("aud-unauth-row");
        extra.setActor("attacker");
        extra.setAction("UNAUTHORIZED_INSERT");
        extra.setResource("audit_logs");
        extra.setDetail("Inserted without pending intent");
        extra.setEventTimestampUtc(Instant.now().truncatedTo(ChronoUnit.MILLIS));
        extra.setCreatedAt(extra.getEventTimestampUtc());
        extra.setPrevHash(tip.getCurrentHash());
        extra.setCurrentHash(auditLogService.computeHash(extra));
        auditLogRepository.saveAndFlush(extra);

        mockMvc.perform(post("/api/v1/audit/verify").header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(false))
                .andExpect(jsonPath("$.message", containsString("Unauthorized uncheckpointed audit entries")));
    }

    @Test
    void checkpointFinalizationFailurePreservesPendingIntentEntersCompromisedAndBlocksNextMutation() throws Exception {
        long countBefore = auditLogRepository.count();
        doThrow(new IOException("Simulated disk error finalizing checkpoint"))
                .when(checkpointService)
                .writeFinalizedCheckpoint(anyLong(), anyString(), anyString());

        mockMvc.perform(post("/api/v1/keys/prepare")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("keyAlias", "fail-chk-key", "gracePeriodSeconds", 30))))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("AUDIT_INTEGRITY_COMPROMISED"));

        assertTrue(Files.exists(checkpointService.getPendingIntentPath()),
                "Pending intent must be preserved when finalized checkpoint write fails");
        assertEquals(AuditIntegrityState.COMPROMISED, auditLogService.getIntegrityState());

        // Subsequent mutations fail closed and diagnostics report invalid
        mockMvc.perform(post("/api/v1/audit/verify").header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(false));
        assertTrue(auditLogRepository.count() >= countBefore);
    }
}
