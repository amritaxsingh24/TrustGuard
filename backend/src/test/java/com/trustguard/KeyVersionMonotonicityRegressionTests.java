package com.trustguard;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustguard.audit.AuditLogService;
import com.trustguard.entity.AuditLogEntity;
import com.trustguard.entity.KeyVersionEntity;
import com.trustguard.entity.ResourceEntity;
import com.trustguard.entity.SimulatedNodeEntity;
import com.trustguard.exception.ConflictException;
import com.trustguard.repository.AuditLogRepository;
import com.trustguard.repository.KeyVersionRepository;
import com.trustguard.repository.ResourceRepository;
import com.trustguard.repository.SimulatedNodeRepository;
import com.trustguard.service.KeyManagementService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.dao.TransientDataAccessResourceException;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Focused regression tests for Finding 1: preventing key-version downgrades in KeyManagementService.commitKey().
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
class KeyVersionMonotonicityRegressionTests {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private KeyManagementService keyManagementService;

    @Autowired
    private KeyVersionRepository keyVersionRepository;

    @Autowired
    private SimulatedNodeRepository nodeRepository;

    @Autowired
    private ResourceRepository resourceRepository;

    @Autowired
    private AuditLogRepository auditLogRepository;

    @MockitoSpyBean
    private AuditLogService auditLogService;

    private String adminToken;
    private String aliceToken;

    @BeforeEach
    void setUp() throws Exception {
        adminToken = login("admin", "TgTestOnly#Seed!2026");
        aliceToken = login("alice", "TgTestOnly#Seed!2026");
    }

    private String login(String username, String password) throws Exception {
        MvcResult res = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("username", username, "password", password))))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readTree(res.getResponse().getContentAsString()).get("token").asText();
    }

    private JsonNode prepareAndAcknowledge(String alias, int graceSeconds) throws Exception {
        MvcResult prep = mockMvc.perform(post("/api/v1/keys/prepare")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "keyAlias", alias,
                                "gracePeriodSeconds", graceSeconds
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("DISTRIBUTED"))
                .andReturn();
        long keyId = objectMapper.readTree(prep.getResponse().getContentAsString()).get("id").asLong();

        MvcResult ack = mockMvc.perform(post("/api/v1/keys/" + keyId + "/acknowledge")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ACKNOWLEDGED"))
                .andReturn();
        return objectMapper.readTree(ack.getResponse().getContentAsString());
    }

    @Test
    void olderPendingVersionCannotCommitAfterNewerVersionAndPersistedStateAndAuditRemainIntact() throws Exception {
        // 1. Start with v1 committed; prepare & acknowledge v2 and v3 for trustguard-data-key
        assertEquals(1, keyManagementService.getActiveCommittedKey(KeyManagementService.DEFAULT_ALIAS).getVersionNumber());
        JsonNode v2 = prepareAndAcknowledge(KeyManagementService.DEFAULT_ALIAS, 0);
        JsonNode v3 = prepareAndAcknowledge(KeyManagementService.DEFAULT_ALIAS, 60);
        long v2Id = v2.get("id").asLong();
        long v3Id = v3.get("id").asLong();
        assertEquals(2, v2.get("versionNumber").asInt());
        assertEquals(3, v3.get("versionNumber").asInt());

        // 2. Commit v3 -> v1 retired, v3 committed, all nodes at 3, all primary resources at v3
        mockMvc.perform(post("/api/v1/keys/" + v3Id + "/commit")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("COMMITTED"))
                .andExpect(jsonPath("$.versionNumber").value(3));

        List<ResourceEntity> resourcesBefore = resourceRepository.findAllByOrderByIdAsc();
        assertFalse(resourcesBefore.isEmpty());
        for (ResourceEntity r : resourcesBefore) {
            if (KeyManagementService.DEFAULT_ALIAS.equals(r.getActiveKeyVersion().getKeyAlias())) {
                assertEquals(3, r.getActiveKeyVersion().getVersionNumber());
            }
        }
        long rejectAuditsBefore = auditLogRepository.findAllByOrderBySeqNumberDesc().stream()
                .filter(a -> "KEY_COMMIT_REJECTED".equals(a.getAction()))
                .count();

        // 3. Attempt to commit stale older pending v2 -> MUST fail with 409 KEY_VERSION_DOWNGRADE_BLOCKED
        mockMvc.perform(post("/api/v1/keys/" + v2Id + "/commit")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("KEY_VERSION_DOWNGRADE_BLOCKED"))
                .andExpect(jsonPath("$.message", containsString("v2")))
                .andExpect(jsonPath("$.message", containsString("v3")));

        // 4. Verify persisted state unchanged
        KeyVersionEntity persistedV1 = keyVersionRepository
                .findByKeyAliasAndVersionNumber(KeyManagementService.DEFAULT_ALIAS, 1).orElseThrow();
        KeyVersionEntity persistedV2 = keyVersionRepository
                .findByKeyAliasAndVersionNumber(KeyManagementService.DEFAULT_ALIAS, 2).orElseThrow();
        KeyVersionEntity persistedV3 = keyVersionRepository
                .findByKeyAliasAndVersionNumber(KeyManagementService.DEFAULT_ALIAS, 3).orElseThrow();

        assertEquals("RETIRED", persistedV1.getStatus());
        assertNotEquals("COMMITTED", persistedV2.getStatus());
        assertEquals("ACKNOWLEDGED", persistedV2.getStatus());
        assertNotNull(persistedV2.getFailureReason());
        assertTrue(persistedV2.getFailureReason().contains("v3"));
        assertEquals("COMMITTED", persistedV3.getStatus());
        assertNull(persistedV3.getCutoffTime());
        assertEquals(3, keyManagementService.getActiveCommittedKey(KeyManagementService.DEFAULT_ALIAS).getVersionNumber());

        List<SimulatedNodeEntity> nodesAfter = nodeRepository.findAllByOrderByIdAsc();
        assertEquals(3, nodesAfter.size());
        for (SimulatedNodeEntity node : nodesAfter) {
            assertEquals(3, node.getCurrentKeyVersion());
        }

        List<ResourceEntity> resourcesAfter = resourceRepository.findAllByOrderByIdAsc();
        assertEquals(resourcesBefore.size(), resourcesAfter.size());
        for (int i = 0; i < resourcesBefore.size(); i++) {
            ResourceEntity before = resourcesBefore.get(i);
            ResourceEntity after = resourcesAfter.get(i);
            assertEquals(before.getActiveKeyVersion().getVersionNumber(), after.getActiveKeyVersion().getVersionNumber());
            assertEquals(before.getContentCiphertextB64(), after.getContentCiphertextB64());
            assertEquals(before.getContentIvB64(), after.getContentIvB64());
        }

        // Primary resource still decrypts cleanly under v3
        mockMvc.perform(post("/api/v1/access/check")
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "sourceService", "portal",
                                "targetService", "vault",
                                "resourceKey", "brief-alice",
                                "action", "read"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.decision").value("ALLOW"))
                .andExpect(jsonPath("$.keyVersionUsed").value(3))
                .andExpect(jsonPath("$.body", containsString("Synthetic Brief Body")));

        // 5. Verify rejection audit entry recorded with alias & candidate context, and hash chain valid
        List<AuditLogEntity> rejectAudits = auditLogRepository.findAllByOrderBySeqNumberDesc().stream()
                .filter(a -> "KEY_COMMIT_REJECTED".equals(a.getAction()))
                .toList();
        assertEquals(rejectAuditsBefore + 1, rejectAudits.size());
        AuditLogEntity latestReject = rejectAudits.get(0);
        assertEquals("admin", latestReject.getActor());
        assertEquals("trustguard-data-key:v2", latestReject.getResource());
        assertTrue(latestReject.getDetail().contains("v2"));
        assertTrue(latestReject.getDetail().contains("v3"));
        assertTrue(auditLogService.verifyChainReadOnly().valid());
    }

    @Test
    void aliasIsolationAllowsIndependentCommitWhileRejectingStaleCommitOnAnotherAlias() throws Exception {
        // Advance primary alias directly to v3, leaving v2 stale pending
        JsonNode primaryV2 = prepareAndAcknowledge(KeyManagementService.DEFAULT_ALIAS, 60);
        JsonNode primaryV3 = prepareAndAcknowledge(KeyManagementService.DEFAULT_ALIAS, 60);
        mockMvc.perform(post("/api/v1/keys/" + primaryV3.get("id").asLong() + "/commit")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk());

        // Stale primary v2 rejected
        mockMvc.perform(post("/api/v1/keys/" + primaryV2.get("id").asLong() + "/commit")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("KEY_VERSION_DOWNGRADE_BLOCKED"));

        // Different alias "secondary-archive-key" MUST commit v1 cleanly despite primary being at v3
        JsonNode secV1 = prepareAndAcknowledge("secondary-archive-key", 60);
        mockMvc.perform(post("/api/v1/keys/" + secV1.get("id").asLong() + "/commit")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keyAlias").value("secondary-archive-key"))
                .andExpect(jsonPath("$.versionNumber").value(1))
                .andExpect(jsonPath("$.status").value("COMMITTED"));

        // Secondary alias also enforces its own monotonicity independently
        JsonNode secV2 = prepareAndAcknowledge("secondary-archive-key", 60);
        JsonNode secV3 = prepareAndAcknowledge("secondary-archive-key", 60);
        mockMvc.perform(post("/api/v1/keys/" + secV3.get("id").asLong() + "/commit")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.versionNumber").value(3));

        mockMvc.perform(post("/api/v1/keys/" + secV2.get("id").asLong() + "/commit")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("KEY_VERSION_DOWNGRADE_BLOCKED"));

        assertEquals(3, keyManagementService.getActiveCommittedKey(KeyManagementService.DEFAULT_ALIAS).getVersionNumber());
        assertEquals(3, keyManagementService.getActiveCommittedKey("secondary-archive-key").getVersionNumber());
    }

    @Test
    void concurrentCommitsForDifferentVersionsOfSameAliasNeverDowngradeState() throws Exception {
        ExecutorService executor = Executors.newFixedThreadPool(2);
        try {
            // Run multiple races across primary and isolated aliases so both thread orderings execute under real locks
            for (int round = 0; round < 5; round++) {
                String alias = (round == 0) ? KeyManagementService.DEFAULT_ALIAS : "concurrent-alias-" + round;
                JsonNode lower = prepareAndAcknowledge(alias, 60);
                JsonNode higher = prepareAndAcknowledge(alias, 60);
                long lowerId = lower.get("id").asLong();
                long higherId = higher.get("id").asLong();
                int lowerVer = lower.get("versionNumber").asInt();
                int higherVer = higher.get("versionNumber").asInt();
                assertTrue(higherVer > lowerVer);

                CountDownLatch gate = new CountDownLatch(1);
                List<Future<Object>> futures = new ArrayList<>();

                // Alternate task submission order to exercise both race outcomes
                long firstId = (round % 2 == 0) ? higherId : lowerId;
                long secondId = (round % 2 == 0) ? lowerId : higherId;

                for (long targetId : List.of(firstId, secondId)) {
                    futures.add(executor.submit(() -> {
                        SecurityContextHolder.getContext().setAuthentication(
                                new UsernamePasswordAuthenticationToken(
                                        "admin", null, List.of(new SimpleGrantedAuthority("ROLE_ADMIN"))
                                )
                        );
                        try {
                            gate.await(5, TimeUnit.SECONDS);
                            return keyManagementService.commitKey(targetId);
                        } catch (ConflictException ex) {
                            return ex;
                        } finally {
                            SecurityContextHolder.clearContext();
                        }
                    }));
                }

                gate.countDown();
                Object r1 = futures.get(0).get(15, TimeUnit.SECONDS);
                Object r2 = futures.get(1).get(15, TimeUnit.SECONDS);

                // In every race: higher MUST commit; lower either succeeded first (and got retired) or was blocked as downgrade
                if (r1 instanceof ConflictException ex) {
                    assertEquals("KEY_VERSION_DOWNGRADE_BLOCKED", ex.getCode());
                }
                if (r2 instanceof ConflictException ex) {
                    assertEquals("KEY_VERSION_DOWNGRADE_BLOCKED", ex.getCode());
                }

                KeyVersionEntity active = keyManagementService.getActiveCommittedKey(alias);
                assertEquals(higherVer, active.getVersionNumber());
                assertEquals("COMMITTED", active.getStatus());

                KeyVersionEntity lowerEntity = keyVersionRepository.findById(lowerId).orElseThrow();
                assertNotEquals("COMMITTED", lowerEntity.getStatus());

                if (KeyManagementService.DEFAULT_ALIAS.equals(alias)) {
                    for (SimulatedNodeEntity node : nodeRepository.findAllByOrderByIdAsc()) {
                        assertEquals(higherVer, node.getCurrentKeyVersion());
                    }
                    for (ResourceEntity res : resourceRepository.findAllByOrderByIdAsc()) {
                        if (alias.equals(res.getActiveKeyVersion().getKeyAlias())) {
                            assertEquals(higherVer, res.getActiveKeyVersion().getVersionNumber());
                        }
                    }
                }
            }
            assertTrue(auditLogService.verifyChainReadOnly().valid());
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void downgradeRejectionStillReturns409AndPreservesStateWhenAuditPersistenceFails() throws Exception {
        JsonNode v2 = prepareAndAcknowledge(KeyManagementService.DEFAULT_ALIAS, 0);
        JsonNode v3 = prepareAndAcknowledge(KeyManagementService.DEFAULT_ALIAS, 60);
        long v2Id = v2.get("id").asLong();
        long v3Id = v3.get("id").asLong();

        mockMvc.perform(post("/api/v1/keys/" + v3Id + "/commit")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("COMMITTED"))
                .andExpect(jsonPath("$.versionNumber").value(3));

        List<ResourceEntity> resourcesBefore = resourceRepository.findAllByOrderByIdAsc();
        assertFalse(resourcesBefore.isEmpty());
        long rejectAuditsBefore = auditLogRepository.findAllByOrderBySeqNumberDesc().stream()
                .filter(a -> "KEY_COMMIT_REJECTED".equals(a.getAction()))
                .count();

        doThrow(new TransientDataAccessResourceException("Simulated audit store outage"))
                .when(auditLogService)
                .appendEvent(anyString(), eq("KEY_COMMIT_REJECTED"), eq("trustguard-data-key:v2"), anyString());

        // Even when rejection audit persistence fails, downgrade must still be blocked with HTTP 409 and no leaked internal detail
        mockMvc.perform(post("/api/v1/keys/" + v2Id + "/commit")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("KEY_VERSION_DOWNGRADE_BLOCKED"))
                .andExpect(jsonPath("$.message", containsString("v2")))
                .andExpect(jsonPath("$.message", containsString("v3")))
                .andExpect(jsonPath("$.message", not(containsString("Simulated audit store outage"))));

        KeyVersionEntity persistedV1 = keyVersionRepository
                .findByKeyAliasAndVersionNumber(KeyManagementService.DEFAULT_ALIAS, 1).orElseThrow();
        KeyVersionEntity persistedV2 = keyVersionRepository
                .findByKeyAliasAndVersionNumber(KeyManagementService.DEFAULT_ALIAS, 2).orElseThrow();
        KeyVersionEntity persistedV3 = keyVersionRepository
                .findByKeyAliasAndVersionNumber(KeyManagementService.DEFAULT_ALIAS, 3).orElseThrow();

        assertEquals("RETIRED", persistedV1.getStatus());
        assertEquals("ACKNOWLEDGED", persistedV2.getStatus());
        assertNotEquals("COMMITTED", persistedV2.getStatus());
        assertEquals("COMMITTED", persistedV3.getStatus());
        assertNull(persistedV3.getCutoffTime());
        assertEquals(3, keyManagementService.getActiveCommittedKey(KeyManagementService.DEFAULT_ALIAS).getVersionNumber());

        List<SimulatedNodeEntity> nodesAfter = nodeRepository.findAllByOrderByIdAsc();
        assertEquals(3, nodesAfter.size());
        for (SimulatedNodeEntity node : nodesAfter) {
            assertEquals(3, node.getCurrentKeyVersion());
        }

        List<ResourceEntity> resourcesAfter = resourceRepository.findAllByOrderByIdAsc();
        assertEquals(resourcesBefore.size(), resourcesAfter.size());
        for (int i = 0; i < resourcesBefore.size(); i++) {
            ResourceEntity before = resourcesBefore.get(i);
            ResourceEntity after = resourcesAfter.get(i);
            assertEquals(before.getActiveKeyVersion().getVersionNumber(), after.getActiveKeyVersion().getVersionNumber());
            assertEquals(before.getContentCiphertextB64(), after.getContentCiphertextB64());
            assertEquals(before.getContentIvB64(), after.getContentIvB64());
        }

        // Primary protected resource remains readable under committed v3
        mockMvc.perform(post("/api/v1/access/check")
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "sourceService", "portal",
                                "targetService", "vault",
                                "resourceKey", "brief-alice",
                                "action", "read"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.decision").value("ALLOW"))
                .andExpect(jsonPath("$.keyVersionUsed").value(3))
                .andExpect(jsonPath("$.body", containsString("Synthetic Brief Body")));

        // Audit failure simulated above means no KEY_COMMIT_REJECTED row was added; existing audit chain stays valid
        long rejectAuditsAfter = auditLogRepository.findAllByOrderBySeqNumberDesc().stream()
                .filter(a -> "KEY_COMMIT_REJECTED".equals(a.getAction()))
                .count();
        assertEquals(rejectAuditsBefore, rejectAuditsAfter);
        assertTrue(auditLogService.verifyChainReadOnly().valid());
    }
}
