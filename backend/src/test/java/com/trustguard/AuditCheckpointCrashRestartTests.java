package com.trustguard;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustguard.audit.AuditCheckpointService;
import com.trustguard.audit.AuditIntegrityState;
import com.trustguard.audit.AuditLogService;
import com.trustguard.entity.AuditLogEntity;
import com.trustguard.repository.AuditLogRepository;
import com.trustguard.repository.DeviceRepository;
import com.trustguard.repository.KeyVersionRepository;
import com.trustguard.repository.UserRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;

import static org.hamcrest.Matchers.containsString;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Isolated crash-consistency and DB snapshot rollback tests across real Spring Boot restarts
 * backed by file-persisted H2 DB and filesystem audit checkpoints in @TempDir.
 */
class AuditCheckpointCrashRestartTests {

    @TempDir
    Path tempDir;

    private String[] buildArgs(Path dbFile, Path keystoreFile) {
        String dbUrl = "jdbc:h2:file:" + dbFile.toAbsolutePath() + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE";
        return new String[]{
                "--spring.profiles.active=local",
                "--server.port=0",
                "--spring.datasource.url=" + dbUrl,
                "--spring.datasource.driver-class-name=org.h2.Driver",
                "--spring.datasource.username=sa",
                "--spring.datasource.password=",
                "--spring.jpa.hibernate.ddl-auto=update",
                "--trustguard.keystore.path=" + keystoreFile.toAbsolutePath(),
                "--trustguard.demo.seed-enabled=true",
                "--trustguard.demo.password=TgTestOnly#Seed!2026"
        };
    }

    private MockMvc buildMvc(ConfigurableApplicationContext ctx) {
        return MockMvcBuilders.webAppContextSetup((WebApplicationContext) ctx)
                .apply(springSecurity())
                .build();
    }

    private String login(MockMvc mvc, ObjectMapper mapper, String username) throws Exception {
        MvcResult res = mvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of("username", username, "password", "TgTestOnly#Seed!2026"))))
                .andExpect(status().isOk())
                .andReturn();
        return mapper.readTree(res.getResponse().getContentAsString()).get("token").asText();
    }

    @Test
    void crashAfterDbCommitBeforeCheckpointPromotesForwardCleanlyOnRestart() throws Exception {
        Path dbFile = tempDir.resolve("promo-db");
        Path ksFile = tempDir.resolve("promo-ks.json");
        String[] args = buildArgs(dbFile, ksFile);

        long preCrashTipSeq;
        AuditLogEntity promotedEntry;
        Path pendingPath;
        Path checkpointPath;

        try (ConfigurableApplicationContext ctx1 = SpringApplication.run(TrustGuardApplication.class, args)) {
            AuditLogService auditService = ctx1.getBean(AuditLogService.class);
            AuditCheckpointService chkService = ctx1.getBean(AuditCheckpointService.class);
            AuditLogRepository auditRepo = ctx1.getBean(AuditLogRepository.class);
            JdbcTemplate jdbc = ctx1.getBean(JdbcTemplate.class);

            auditService.appendEvent("admin", "BASELINE_OP", "ks", "Before simulated crash");
            AuditLogEntity tip = auditRepo.findTopByOrderBySeqNumberDesc().orElseThrow();
            preCrashTipSeq = tip.getSeqNumber();

            // Simulate exact crash state: entry N+1 committed to DB and valid pending intent written, while checkpoint remains at N
            promotedEntry = new AuditLogEntity();
            promotedEntry.setSeqNumber(preCrashTipSeq + 1L);
            promotedEntry.setEventId("aud-crash-committed");
            promotedEntry.setActor("admin");
            promotedEntry.setAction("KEY_COMMITTED");
            promotedEntry.setResource("trustguard-data-key:v2");
            promotedEntry.setDetail("Committed before crash prior to checkpoint finalize");
            promotedEntry.setEventTimestampUtc(Instant.now().truncatedTo(ChronoUnit.MILLIS));
            promotedEntry.setCreatedAt(promotedEntry.getEventTimestampUtc());
            promotedEntry.setPrevHash(tip.getCurrentHash());
            promotedEntry.setCurrentHash(auditService.computeHash(promotedEntry));

            chkService.writePendingIntent(
                    tip.getSeqNumber(),
                    tip.getCurrentHash(),
                    promotedEntry.getSeqNumber(),
                    promotedEntry.getEventId(),
                    promotedEntry.getCurrentHash()
            );
            jdbc.update(
                    "INSERT INTO audit_logs (event_id, seq_number, actor, action, resource, detail, event_timestamp_utc, prev_hash, current_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    promotedEntry.getEventId(),
                    promotedEntry.getSeqNumber(),
                    promotedEntry.getActor(),
                    promotedEntry.getAction(),
                    promotedEntry.getResource(),
                    promotedEntry.getDetail(),
                    Timestamp.from(promotedEntry.getEventTimestampUtc()),
                    promotedEntry.getPrevHash(),
                    promotedEntry.getCurrentHash(),
                    Timestamp.from(promotedEntry.getCreatedAt())
            );
            pendingPath = chkService.getPendingIntentPath();
            checkpointPath = chkService.getCheckpointPath();
            assertTrue(Files.exists(pendingPath));
        } finally {
            SecurityContextHolder.clearContext();
        }

        // Restart: must verify pending HMAC + DB[N+1], promote checkpoint to N+1, clear pending, and stay HEALTHY
        try (ConfigurableApplicationContext ctx2 = SpringApplication.run(TrustGuardApplication.class, args)) {
            AuditLogService auditService2 = ctx2.getBean(AuditLogService.class);
            AuditCheckpointService chkService2 = ctx2.getBean(AuditCheckpointService.class);
            assertEquals(AuditIntegrityState.HEALTHY, auditService2.getIntegrityState());
            assertTrue(auditService2.verifyChainReadOnly().valid());
            assertFalse(Files.exists(pendingPath), "Promoted pending intent should be cleaned up");
            AuditCheckpointService.FinalizedCheckpoint promotedChk = chkService2.readVerifiedCheckpoint().orElseThrow();
            assertEquals(preCrashTipSeq + 1L, promotedChk.checkpointSeq());
            assertEquals(promotedEntry.getCurrentHash(), promotedChk.checkpointHash());

            // Mutations work normally after verified promotion
            MockMvc mvc2 = buildMvc(ctx2);
            ObjectMapper mapper2 = ctx2.getBean(ObjectMapper.class);
            String adminToken2 = login(mvc2, mapper2, "admin");
            mvc2.perform(post("/api/v1/keys/prepare")
                            .header("Authorization", "Bearer " + adminToken2)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"keyAlias\":\"post-promo-key\",\"gracePeriodSeconds\":30}"))
                    .andExpect(status().isOk());
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    @Test
    void crashBeforeDbCommitEntersUnresolvedPendingAppendPreservesPendingAndAllowsOnlyAuthAndDiagnostics() throws Exception {
        Path dbFile = tempDir.resolve("unres-db");
        Path ksFile = tempDir.resolve("unres-ks.json");
        String[] args = buildArgs(dbFile, ksFile);

        long seqBefore;
        Path pendingPath;
        Path checkpointPath;
        String pendingContent;

        try (ConfigurableApplicationContext ctx1 = SpringApplication.run(TrustGuardApplication.class, args)) {
            AuditLogService auditService = ctx1.getBean(AuditLogService.class);
            AuditCheckpointService chkService = ctx1.getBean(AuditCheckpointService.class);
            AuditLogRepository auditRepo = ctx1.getBean(AuditLogRepository.class);

            auditService.appendEvent("admin", "PRE_CRASH_OP", "ks", "Committed before interrupted append");
            AuditLogEntity tip = auditRepo.findTopByOrderBySeqNumberDesc().orElseThrow();
            seqBefore = tip.getSeqNumber();

            // Simulate pending intent on disk while DB stopped at N (either pre-commit crash or uncheckpointed deletion)
            chkService.writePendingIntent(tip.getSeqNumber(), tip.getCurrentHash(), seqBefore + 1L, "aud-interrupted", "d".repeat(64));
            pendingPath = chkService.getPendingIntentPath();
            checkpointPath = chkService.getCheckpointPath();
            pendingContent = Files.readString(pendingPath);
        } finally {
            SecurityContextHolder.clearContext();
        }

        try (ConfigurableApplicationContext ctx2 = SpringApplication.run(TrustGuardApplication.class, args)) {
            AuditLogService auditService2 = ctx2.getBean(AuditLogService.class);
            AuditCheckpointService chkService2 = ctx2.getBean(AuditCheckpointService.class);
            AuditLogRepository auditRepo2 = ctx2.getBean(AuditLogRepository.class);

            assertEquals(AuditIntegrityState.UNRESOLVED_PENDING_APPEND, auditService2.getIntegrityState());
            assertFalse(auditService2.verifyChainReadOnly().valid());

            // Pending artifact is preserved verbatim and checkpoint is not rewound
            assertTrue(Files.exists(pendingPath));
            assertEquals(pendingContent, Files.readString(pendingPath));
            assertEquals(seqBefore, chkService2.readVerifiedCheckpoint().orElseThrow().checkpointSeq());

            MockMvc mvc2 = buildMvc(ctx2);
            ObjectMapper mapper2 = ctx2.getBean(ObjectMapper.class);

            // Health, auth, and diagnostics remain accessible (not global 503); auth does not extend broken chain
            mvc2.perform(get("/api/v1/health")).andExpect(status().isOk());
            long countDuringDegraded = auditRepo2.count();
            String adminToken2 = login(mvc2, mapper2, "admin");
            assertEquals(countDuringDegraded, auditRepo2.count());

            mvc2.perform(post("/api/v1/audit/verify").header("Authorization", "Bearer " + adminToken2))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.valid").value(false))
                    .andExpect(jsonPath("$.message", containsString("UNRESOLVED_PENDING_APPEND")));

            // Mutations fail closed with HTTP 409 AUDIT_INTEGRITY_UNRESOLVED
            mvc2.perform(post("/api/v1/keys/prepare")
                            .header("Authorization", "Bearer " + adminToken2)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"keyAlias\":\"blocked-key\",\"gracePeriodSeconds\":30}"))
                    .andExpect(status().isConflict())
                    .andExpect(jsonPath("$.code").value("AUDIT_INTEGRITY_UNRESOLVED"));
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    @Test
    void restoringOlderDatabaseSnapshotAcrossRestartIsDetectedAndStaysCompromised() throws Exception {
        Path dbFile = tempDir.resolve("snap-db");
        Path ksFile = tempDir.resolve("snap-ks.json");
        String[] args = buildArgs(dbFile, ksFile);

        long snapshotTipSeq;
        long latestSeqBeforeRollback;

        try (ConfigurableApplicationContext ctx1 = SpringApplication.run(TrustGuardApplication.class, args)) {
            AuditLogService auditService = ctx1.getBean(AuditLogService.class);
            AuditLogRepository auditRepo = ctx1.getBean(AuditLogRepository.class);
            JdbcTemplate jdbc = ctx1.getBean(JdbcTemplate.class);

            auditService.appendEvent("admin", "SNAP_T1", "vault", "Entry at snapshot point T1");
            snapshotTipSeq = auditRepo.findTopByOrderBySeqNumberDesc().orElseThrow().getSeqNumber();

            auditService.appendEvent("admin", "SNAP_T2", "vault", "Entry after T1");
            auditService.appendEvent("admin", "SNAP_T3", "vault", "Latest entry before rollback");
            latestSeqBeforeRollback = auditRepo.findTopByOrderBySeqNumberDesc().orElseThrow().getSeqNumber();
            assertTrue(latestSeqBeforeRollback > snapshotTipSeq);

            // Simulate older DB snapshot restore back to T1 while external checkpoint remains at T3
            jdbc.update("DELETE FROM audit_logs WHERE seq_number > ?", snapshotTipSeq);
        } finally {
            SecurityContextHolder.clearContext();
        }

        try (ConfigurableApplicationContext ctx2 = SpringApplication.run(TrustGuardApplication.class, args)) {
            AuditLogService auditService2 = ctx2.getBean(AuditLogService.class);
            assertEquals(AuditIntegrityState.COMPROMISED, auditService2.getIntegrityState());
            assertFalse(auditService2.verifyChainReadOnly().valid());

            MockMvc mvc2 = buildMvc(ctx2);
            ObjectMapper mapper2 = ctx2.getBean(ObjectMapper.class);
            String adminToken2 = login(mvc2, mapper2, "admin");

            MvcResult verifyRes = mvc2.perform(post("/api/v1/audit/verify").header("Authorization", "Bearer " + adminToken2))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.valid").value(false))
                    .andReturn();
            JsonNode body = mapper2.readTree(verifyRes.getResponse().getContentAsString());
            assertTrue(body.get("message").asText().contains("COMPROMISED"));

            mvc2.perform(post("/api/v1/keys/prepare")
                            .header("Authorization", "Bearer " + adminToken2)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"keyAlias\":\"rollback-blocked\",\"gracePeriodSeconds\":30}"))
                    .andExpect(status().isConflict())
                    .andExpect(jsonPath("$.code").value("AUDIT_INTEGRITY_COMPROMISED"));
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    @Test
    void wipedDatabaseWithExistingCheckpointSkipsSeedingStartsCleanlyAndKeepsDiagnosticsAccessible() throws Exception {
        Path dbFile = tempDir.resolve("wiped-db");
        Path ksFile = tempDir.resolve("wiped-ks.json");
        String[] args = buildArgs(dbFile, ksFile);

        Path checkpointPath;
        String checkpointBefore;
        byte[] keystoreBytesBefore;

        try (ConfigurableApplicationContext ctx1 = SpringApplication.run(TrustGuardApplication.class, args)) {
            AuditLogService auditService = ctx1.getBean(AuditLogService.class);
            AuditCheckpointService chkService = ctx1.getBean(AuditCheckpointService.class);
            auditService.appendEvent("admin", "PRE_WIPE_EVENT", "system", "Committed before simulated full DB wipe");
            assertTrue(auditService.verifyChainReadOnly().valid());

            checkpointPath = chkService.getCheckpointPath();
            assertTrue(Files.exists(checkpointPath));
            checkpointBefore = Files.readString(checkpointPath);
            keystoreBytesBefore = Files.readAllBytes(ksFile);
        } finally {
            SecurityContextHolder.clearContext();
        }

        // Wipe the entire database (including users & audit_logs) while leaving the finalized checkpoint intact
        Files.deleteIfExists(tempDir.resolve("wiped-db.mv.db"));
        Files.deleteIfExists(tempDir.resolve("wiped-db.trace.db"));

        try (ConfigurableApplicationContext ctx2 = SpringApplication.run(TrustGuardApplication.class, args)) {
            assertTrue(ctx2.isRunning(), "Application must still start so diagnostics stay accessible");

            AuditLogService auditService2 = ctx2.getBean(AuditLogService.class);
            UserRepository userRepo2 = ctx2.getBean(UserRepository.class);
            DeviceRepository deviceRepo2 = ctx2.getBean(DeviceRepository.class);
            KeyVersionRepository keyRepo2 = ctx2.getBean(KeyVersionRepository.class);
            AuditLogRepository auditRepo2 = ctx2.getBean(AuditLogRepository.class);

            assertEquals(AuditIntegrityState.COMPROMISED, auditService2.getIntegrityState());
            assertFalse(auditService2.verifyChainReadOnly().valid());

            // Verify zero seed users, devices, keys, or audit entries were created
            assertEquals(0L, userRepo2.count());
            assertEquals(0L, deviceRepo2.count());
            assertEquals(0L, keyRepo2.count());
            assertEquals(0L, auditRepo2.count());
            assertArrayEquals(keystoreBytesBefore, Files.readAllBytes(ksFile));
            assertEquals(checkpointBefore, Files.readString(checkpointPath));

            // Health and audit diagnostic endpoints remain accessible
            MockMvc mvc2 = buildMvc(ctx2);
            mvc2.perform(get("/api/v1/health")).andExpect(status().isOk());
            mvc2.perform(post("/api/v1/audit/verify")
                            .with(SecurityMockMvcRequestPostProcessors.user("admin").roles("ADMIN")))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.valid").value(false))
                    .andExpect(jsonPath("$.totalEntries").value(0))
                    .andExpect(jsonPath("$.message", containsString("COMPROMISED")));
            mvc2.perform(get("/api/v1/audit")
                            .with(SecurityMockMvcRequestPostProcessors.user("admin").roles("ADMIN")))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.latestVerification.valid").value(false));
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    @Test
    void cleanFirstBootWithoutCheckpointSeedsNormallyAndCreatesHealthyCheckpoint() throws Exception {
        Path dbFile = tempDir.resolve("clean-boot-db");
        Path ksFile = tempDir.resolve("clean-boot-ks.json");
        String[] args = buildArgs(dbFile, ksFile);

        try (ConfigurableApplicationContext ctx = SpringApplication.run(TrustGuardApplication.class, args)) {
            AuditLogService auditService = ctx.getBean(AuditLogService.class);
            AuditCheckpointService chkService = ctx.getBean(AuditCheckpointService.class);
            UserRepository userRepo = ctx.getBean(UserRepository.class);
            DeviceRepository deviceRepo = ctx.getBean(DeviceRepository.class);
            KeyVersionRepository keyRepo = ctx.getBean(KeyVersionRepository.class);
            AuditLogRepository auditRepo = ctx.getBean(AuditLogRepository.class);

            assertEquals(AuditIntegrityState.HEALTHY, auditService.getIntegrityState());
            assertTrue(auditService.verifyChainReadOnly().valid());
            assertEquals(4L, userRepo.count());
            assertEquals(4L, deviceRepo.count());
            assertEquals(1L, keyRepo.count());
            assertTrue(auditRepo.count() >= 1L);
            assertTrue(Files.exists(chkService.getCheckpointPath()));
            assertFalse(Files.exists(chkService.getPendingIntentPath()));
        } finally {
            SecurityContextHolder.clearContext();
        }
    }
}
