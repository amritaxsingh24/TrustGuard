package com.trustguard.audit;

import com.trustguard.dto.AuditVerifyResponse;
import com.trustguard.entity.AuditLogEntity;
import com.trustguard.exception.AuditIntegrityException;
import com.trustguard.exception.ResourceNotFoundException;
import com.trustguard.repository.AuditLogRepository;
import com.trustguard.security.SecurityUtils;
import com.trustguard.util.CanonicalJsonUtil;
import com.trustguard.util.HashUtil;
import com.zaxxer.hikari.HikariDataSource;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import javax.sql.DataSource;
import java.io.IOException;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Calendar;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.TimeZone;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;

@Service
public class AuditLogService {

    private static final Logger log = LoggerFactory.getLogger(AuditLogService.class);

    public static final String GENESIS_HASH = "0".repeat(64);
    public static final String LIMITATION_NOTICE =
            "Checkpoint notice: Audit logs are anchored to an external HMAC-SHA-256 authenticated chain-head "
            + "checkpoint and write-ahead pending intent outside the primary database. This detects DB-only "
            + "tail deletion, full-table wipes, hash rewrites, and snapshot rollbacks, though a host-level "
            + "compromise controlling both the database and checkpoint/root key store remains outside local detection.";

    private static final String SELECT_LATEST_SQL =
            "SELECT seq_number, current_hash FROM audit_logs ORDER BY seq_number DESC LIMIT 1";
    private static final String INSERT_AUDIT_SQL =
            "INSERT INTO audit_logs (event_id, seq_number, actor, action, resource, detail, "
                    + "event_timestamp_utc, prev_hash, current_hash, created_at) "
                    + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

    private final AuditLogRepository auditLogRepository;
    private final TransactionTemplate requiresNewTx;
    private final HikariDataSource auditDataSource;
    private final boolean auditPoolIsH2;
    private final TransactionTemplate auditTxTemplate;
    private final JdbcTemplate auditJdbcTemplate;
    private final AuditCheckpointService checkpointService;
    private final ReentrantLock appendLock = new ReentrantLock(true);
    private final AtomicInteger recordedVerificationFailures = new AtomicInteger(0);
    private volatile AuditIntegrityState integrityState = AuditIntegrityState.HEALTHY;
    private volatile boolean checkpointFinalizationFailed = false;
    private volatile String lastIntegrityMessage = "Audit integrity verified";

    public AuditLogService(AuditLogRepository auditLogRepository, PlatformTransactionManager transactionManager) {
        this(auditLogRepository, transactionManager, null, null);
    }

    public AuditLogService(
            AuditLogRepository auditLogRepository,
            PlatformTransactionManager transactionManager,
            DataSource primaryDataSource
    ) {
        this(auditLogRepository, transactionManager, primaryDataSource, null);
    }

    @Autowired
    public AuditLogService(
            AuditLogRepository auditLogRepository,
            PlatformTransactionManager transactionManager,
            DataSource primaryDataSource,
            @Autowired(required = false) AuditCheckpointService checkpointService
    ) {
        this.auditLogRepository = auditLogRepository;
        this.checkpointService = checkpointService;
        this.requiresNewTx = new TransactionTemplate(transactionManager);
        this.requiresNewTx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);

        HikariDataSource dedicatedPool = createDedicatedAuditPool(primaryDataSource);
        this.auditDataSource = dedicatedPool;
        this.auditPoolIsH2 = dedicatedPool != null
                && dedicatedPool.getJdbcUrl().toLowerCase(Locale.ROOT).startsWith("jdbc:h2:");
        if (dedicatedPool != null) {
            this.auditTxTemplate = new TransactionTemplate(new DataSourceTransactionManager(dedicatedPool));
            this.auditJdbcTemplate = new JdbcTemplate(dedicatedPool);
        } else {
            this.auditTxTemplate = null;
            this.auditJdbcTemplate = null;
        }
    }

    @PreDestroy
    public void shutdownAuditPool() {
        if (auditDataSource != null && !auditDataSource.isClosed()) {
            auditDataSource.close();
        }
    }

    private HikariDataSource createDedicatedAuditPool(DataSource primaryDataSource) {
        if (!(primaryDataSource instanceof HikariDataSource hikari)) {
            return null;
        }
        String jdbcUrl = hikari.getJdbcUrl();
        if (jdbcUrl == null || jdbcUrl.isBlank()) {
            return null;
        }
        HikariDataSource pool = new HikariDataSource();
        pool.setPoolName("TrustGuardAuditPool");
        pool.setJdbcUrl(jdbcUrl);
        pool.setUsername(hikari.getUsername());
        pool.setPassword(hikari.getPassword());
        if (hikari.getDriverClassName() != null && !hikari.getDriverClassName().isBlank()) {
            pool.setDriverClassName(hikari.getDriverClassName());
        }
        if (hikari.getDataSourceProperties() != null && !hikari.getDataSourceProperties().isEmpty()) {
            pool.setDataSourceProperties(hikari.getDataSourceProperties());
        }
        pool.setMaximumPoolSize(2);
        pool.setMinimumIdle(1);
        pool.setAutoCommit(false);
        return pool;
    }

    /**
     * Startup audit integrity reconciliation run under StartupRecoveryLifecycle before HTTP traffic opens.
     * Promotes an interrupted append forward if and only if DB holds the exact entry matching the
     * HMAC-authenticated pending intent; otherwise records UNRESOLVED_PENDING_APPEND or COMPROMISED
     * while keeping authentication and read-only audit diagnostics accessible.
     */
    public AuditVerifyResponse reconcileAndVerifyOnStartup() {
        appendLock.lock();
        try {
            AuditVerifyResponse result = reconcileAndVerifyLocked(true);
            if (!result.valid()) {
                recordedVerificationFailures.incrementAndGet();
                log.error("Startup audit integrity check ended in state {}: {}", integrityState, result.message());
            }
            return result;
        } finally {
            appendLock.unlock();
        }
    }

    public AuditIntegrityState getIntegrityState() {
        appendLock.lock();
        try {
            reconcileAndVerifyLocked(false);
            return integrityState;
        } finally {
            appendLock.unlock();
        }
    }

    public void ensureIntegrityHealthy() {
        appendLock.lock();
        try {
            ensureIntegrityHealthyLocked();
        } finally {
            appendLock.unlock();
        }
    }

    private void ensureIntegrityHealthyLocked() {
        reconcileAndVerifyLocked(false);
        if (integrityState == AuditIntegrityState.UNRESOLVED_PENDING_APPEND) {
            throw new AuditIntegrityException(
                    "AUDIT_INTEGRITY_UNRESOLVED",
                    "Operation blocked: audit log has an unresolved interrupted append; inspect audit diagnostics"
            );
        }
        if (integrityState == AuditIntegrityState.COMPROMISED) {
            throw new AuditIntegrityException(
                    "AUDIT_INTEGRITY_COMPROMISED",
                    "Operation blocked: audit log integrity check failed; inspect audit diagnostics"
            );
        }
    }

    /**
     * Best-effort audit logging for authentication sign-in/sign-out/rate-limit events.
     * Refuses to append to an unhealthy audit chain so authentication stays available for
     * diagnostics without contaminating a truncated or unresolved log.
     */
    public AuditLogEntity appendAuthEventBestEffort(String actor, String action, String resource, String detail) {
        appendLock.lock();
        try {
            reconcileAndVerifyLocked(false);
            if (integrityState != AuditIntegrityState.HEALTHY) {
                log.warn("Skipped appending auth event {} because audit integrity state is {}", action, integrityState);
                return null;
            }
            return appendEventInternalLocked(actor, action, resource, detail);
        } finally {
            appendLock.unlock();
        }
    }

    /**
     * Appends a tamper-evident hash-chained audit record on a dedicated connection pool
     * isolated from the primary application pool so outer transactions cannot cause
     * HikariCP exhaustion deadlocks under concurrent load.
     */
    public AuditLogEntity appendEvent(String actor, String action, String resource, String detail) {
        appendLock.lock();
        try {
            ensureIntegrityHealthyLocked();
            return appendEventInternalLocked(actor, action, resource, detail);
        } finally {
            appendLock.unlock();
        }
    }

    private AuditLogEntity appendEventInternalLocked(String actor, String action, String resource, String detail) {
        LatestTip tip = readLatestTipFromDb();
        long nextSeq = tip.seqNumber() + 1L;
        String prevHash = tip.currentHash();
        AuditLogEntity entity = buildEntry(nextSeq, prevHash, actor, action, resource, detail);

        if (checkpointService != null) {
            try {
                checkpointService.writePendingIntent(
                        tip.seqNumber(),
                        prevHash,
                        entity.getSeqNumber(),
                        entity.getEventId(),
                        entity.getCurrentHash()
                );
            } catch (IOException | RuntimeException ex) {
                log.error("Failed writing authenticated audit pending intent at sequence #{}", nextSeq, ex);
                throw new AuditIntegrityException(
                        "AUDIT_INTEGRITY_COMPROMISED",
                        "Operation blocked: unable to persist authenticated audit intent"
                );
            }
        }

        AuditLogEntity persisted;
        try {
            if (auditTxTemplate != null && auditJdbcTemplate != null) {
                persisted = auditTxTemplate.execute(status -> insertPreparedWithDedicatedJdbc(entity));
            } else {
                persisted = requiresNewTx.execute(status -> auditLogRepository.save(entity));
            }
        } catch (RuntimeException dbEx) {
            if (checkpointService != null) {
                if (!eventExistsInDb(entity.getEventId())) {
                    checkpointService.deletePendingIntentIfPresent();
                } else {
                    latchCheckpointFinalizationFailure(
                            "Database commit persisted audit entry #" + nextSeq + " after exception before checkpoint finalization",
                            dbEx
                    );
                }
            }
            throw dbEx;
        }

        if (checkpointService != null) {
            try {
                checkpointService.writeFinalizedCheckpoint(
                        persisted.getSeqNumber(),
                        persisted.getEventId(),
                        persisted.getCurrentHash()
                );
                checkpointService.deletePendingIntentIfPresent();
            } catch (IOException | RuntimeException ex) {
                latchCheckpointFinalizationFailure(
                        "Audit checkpoint finalization failed after database commit at sequence #" + persisted.getSeqNumber(),
                        ex
                );
                throw new AuditIntegrityException(
                        "AUDIT_INTEGRITY_COMPROMISED",
                        "Operation blocked: audit checkpoint finalization failed; inspect audit diagnostics"
                );
            }
        }
        return persisted;
    }

    private void latchCheckpointFinalizationFailure(String message, Exception ex) {
        checkpointFinalizationFailed = true;
        integrityState = AuditIntegrityState.COMPROMISED;
        lastIntegrityMessage = message;
        recordedVerificationFailures.incrementAndGet();
        log.error(message, ex);
    }

    private record LatestTip(long seqNumber, String currentHash) {
    }

    private LatestTip readLatestTipFromDb() {
        if (auditJdbcTemplate != null) {
            List<Map<String, Object>> latestRows = auditJdbcTemplate.queryForList(SELECT_LATEST_SQL);
            if (latestRows.isEmpty()) {
                return new LatestTip(0L, GENESIS_HASH);
            }
            Map<String, Object> latest = latestRows.get(0);
            long seq = (latest.get("seq_number") instanceof Number n) ? n.longValue() : 0L;
            String hash = latest.get("current_hash") != null ? latest.get("current_hash").toString() : GENESIS_HASH;
            return new LatestTip(seq, hash);
        }
        AuditLogEntity latest = auditLogRepository.findTopByOrderBySeqNumberDesc().orElse(null);
        return latest == null
                ? new LatestTip(0L, GENESIS_HASH)
                : new LatestTip(latest.getSeqNumber(), latest.getCurrentHash());
    }

    private boolean eventExistsInDb(String eventId) {
        try {
            if (auditJdbcTemplate != null) {
                Integer count = auditJdbcTemplate.queryForObject(
                        "SELECT COUNT(*) FROM audit_logs WHERE event_id = ?",
                        Integer.class,
                        eventId
                );
                return count != null && count > 0;
            }
            return auditLogRepository.findByEventId(eventId).isPresent();
        } catch (RuntimeException ex) {
            return true;
        }
    }

    private AuditLogEntity insertPreparedWithDedicatedJdbc(AuditLogEntity entity) {
        KeyHolder keyHolder = new GeneratedKeyHolder();

        auditJdbcTemplate.update(con -> {
            PreparedStatement ps = con.prepareStatement(INSERT_AUDIT_SQL, Statement.RETURN_GENERATED_KEYS);
            ps.setString(1, entity.getEventId());
            ps.setLong(2, entity.getSeqNumber());
            ps.setString(3, entity.getActor());
            ps.setString(4, entity.getAction());
            ps.setString(5, entity.getResource());
            ps.setString(6, entity.getDetail());
            bindUtcInstant(ps, 7, entity.getEventTimestampUtc());
            ps.setString(8, entity.getPrevHash());
            ps.setString(9, entity.getCurrentHash());
            bindUtcInstant(ps, 10, entity.getCreatedAt());
            return ps;
        }, keyHolder);

        Number key = keyHolder.getKey();
        if (key != null) {
            entity.setId(key.longValue());
        }
        return entity;
    }

    private void bindUtcInstant(PreparedStatement ps, int index, Instant instant) throws SQLException {
        if (auditPoolIsH2) {
            ps.setObject(index, OffsetDateTime.ofInstant(instant, ZoneOffset.UTC));
        } else {
            ps.setTimestamp(index, Timestamp.from(instant), Calendar.getInstance(TimeZone.getTimeZone("UTC")));
        }
    }

    private AuditLogEntity buildEntry(
            long nextSeq,
            String prevHash,
            String actor,
            String action,
            String resource,
            String detail
    ) {
        String eventId = "aud-" + nextSeq + "-" + UUID.randomUUID().toString().substring(0, 8);
        Instant now = Instant.now().truncatedTo(ChronoUnit.MILLIS);

        AuditLogEntity entity = new AuditLogEntity();
        entity.setEventId(eventId);
        entity.setSeqNumber(nextSeq);
        entity.setActor(truncate(actor, 64));
        entity.setAction(truncate(action, 80));
        entity.setResource(truncate(resource, 128));
        entity.setDetail(truncate(detail, 500));
        entity.setEventTimestampUtc(now);
        entity.setPrevHash(prevHash);
        entity.setCurrentHash(computeHash(entity));
        entity.setCreatedAt(now);
        return entity;
    }

    public AuditVerifyResponse.AuditListResponse listAuditLogs() {
        boolean admin = SecurityUtils.isAdmin();
        String caller = admin ? null : SecurityUtils.currentUsername();
        AuditVerifyResponse globalStatus = verifyChainReadOnly();
        List<AuditVerifyResponse.AuditEntryDto> entries = auditLogRepository.findAllByOrderBySeqNumberDesc()
                .stream()
                .filter(e -> admin || caller.equals(e.getActor()))
                .map(e -> new AuditVerifyResponse.AuditEntryDto(
                        e.getId(),
                        e.getEventId(),
                        e.getSeqNumber(),
                        e.getActor(),
                        e.getAction(),
                        e.getResource(),
                        e.getDetail(),
                        e.getEventTimestampUtc(),
                        e.getPrevHash(),
                        e.getCurrentHash()
                ))
                .toList();
        AuditVerifyResponse scopedVerification = admin
                ? globalStatus
                : new AuditVerifyResponse(
                        globalStatus.valid(),
                        entries.size(),
                        entries.size(),
                        null,
                        null,
                        null,
                        null,
                        globalStatus.valid() ? 0 : 1,
                        "Caller-scoped audit view (" + entries.size() + " entries for " + caller + ")",
                        LIMITATION_NOTICE,
                        globalStatus.verifiedAt()
                );
        return new AuditVerifyResponse.AuditListResponse(entries, scopedVerification);
    }

    public AuditVerifyResponse verifyChain() {
        AuditVerifyResponse result = verifyChainReadOnly();
        if (!result.valid()) {
            recordedVerificationFailures.incrementAndGet();
            return new AuditVerifyResponse(
                    false,
                    result.totalEntries(),
                    result.checkedEntries(),
                    result.firstMismatchSeq(),
                    result.firstMismatchEventId(),
                    result.expectedHash(),
                    result.actualHash(),
                    recordedVerificationFailures.get(),
                    result.message(),
                    result.limitationNotice(),
                    result.verifiedAt()
            );
        }
        return result;
    }

    public AuditVerifyResponse verifyChainReadOnly() {
        appendLock.lock();
        try {
            return reconcileAndVerifyLocked(false);
        } finally {
            appendLock.unlock();
        }
    }

    private AuditVerifyResponse reconcileAndVerifyLocked(boolean allowPromotePendingOnStartup) {
        List<AuditLogEntity> ordered = auditLogRepository.findAllByOrderBySeqNumberAsc();
        String expectedPrev = GENESIS_HASH;
        long expectedSeq = 1L;
        int checked = 0;

        for (AuditLogEntity entry : ordered) {
            if (entry.getSeqNumber() != expectedSeq || !HashUtil.constantTimeEquals(expectedPrev, entry.getPrevHash())) {
                integrityState = AuditIntegrityState.COMPROMISED;
                lastIntegrityMessage = "Chain link mismatch at sequence #" + entry.getSeqNumber() + " (" + entry.getEventId() + ")";
                return invalidResponse(
                        ordered.size(),
                        checked,
                        entry.getSeqNumber(),
                        entry.getEventId(),
                        expectedPrev,
                        entry.getPrevHash(),
                        "[COMPROMISED] " + lastIntegrityMessage
                );
            }
            String expectedHash = computeHash(entry);
            checked++;
            if (!HashUtil.constantTimeEquals(expectedHash, entry.getCurrentHash())) {
                integrityState = AuditIntegrityState.COMPROMISED;
                lastIntegrityMessage = "SHA-256 content hash mismatch at sequence #" + entry.getSeqNumber() + " (" + entry.getEventId() + ")";
                return invalidResponse(
                        ordered.size(),
                        checked,
                        entry.getSeqNumber(),
                        entry.getEventId(),
                        expectedHash,
                        entry.getCurrentHash(),
                        "[COMPROMISED] " + lastIntegrityMessage
                );
            }
            expectedPrev = expectedHash;
            expectedSeq++;
        }

        if (checkpointFinalizationFailed) {
            integrityState = AuditIntegrityState.COMPROMISED;
            return invalidResponse(
                    ordered.size(),
                    checked,
                    ordered.isEmpty() ? 1L : ordered.get(ordered.size() - 1).getSeqNumber(),
                    ordered.isEmpty() ? null : ordered.get(ordered.size() - 1).getEventId(),
                    null,
                    ordered.isEmpty() ? null : ordered.get(ordered.size() - 1).getCurrentHash(),
                    "[COMPROMISED] " + lastIntegrityMessage
            );
        }

        if (checkpointService == null) {
            integrityState = AuditIntegrityState.HEALTHY;
            lastIntegrityMessage = "Verified " + checked + " chained audit records from genesis.";
            return validResponse(ordered.size(), checked, lastIntegrityMessage);
        }

        Optional<AuditCheckpointService.FinalizedCheckpoint> checkpointOpt;
        Optional<AuditCheckpointService.PendingIntent> pendingOpt;
        try {
            checkpointOpt = checkpointService.readVerifiedCheckpoint();
            pendingOpt = checkpointService.readVerifiedPendingIntent();
        } catch (RuntimeException ex) {
            integrityState = AuditIntegrityState.COMPROMISED;
            lastIntegrityMessage = ex.getMessage() != null ? ex.getMessage() : "Audit checkpoint integrity verification failed";
            return invalidResponse(
                    ordered.size(),
                    checked,
                    ordered.isEmpty() ? 1L : ordered.get(ordered.size() - 1).getSeqNumber(),
                    ordered.isEmpty() ? null : ordered.get(ordered.size() - 1).getEventId(),
                    null,
                    null,
                    "[COMPROMISED] " + lastIntegrityMessage
            );
        }

        AuditLogEntity dbTip = ordered.isEmpty() ? null : ordered.get(ordered.size() - 1);
        long dbMaxSeq = dbTip != null ? dbTip.getSeqNumber() : 0L;

        if (pendingOpt.isPresent()) {
            AuditCheckpointService.PendingIntent pending = pendingOpt.get();
            if (checkpointOpt.isPresent()) {
                AuditCheckpointService.FinalizedCheckpoint chk = checkpointOpt.get();
                if (pending.baseSeq() != chk.checkpointSeq()
                        || !HashUtil.constantTimeEquals(pending.baseHash(), chk.checkpointHash())) {
                    integrityState = AuditIntegrityState.COMPROMISED;
                    lastIntegrityMessage = "Pending audit intent does not match finalized checkpoint at sequence #" + chk.checkpointSeq();
                    return invalidResponse(ordered.size(), checked, pending.pendingSeq(), pending.pendingEventId(),
                            chk.checkpointHash(), pending.baseHash(), "[COMPROMISED] " + lastIntegrityMessage);
                }
            } else if (pending.baseSeq() != 0L || !HashUtil.constantTimeEquals(pending.baseHash(), GENESIS_HASH)) {
                integrityState = AuditIntegrityState.COMPROMISED;
                lastIntegrityMessage = "Pending audit intent references sequence #" + pending.baseSeq() + " without a finalized checkpoint";
                return invalidResponse(ordered.size(), checked, pending.pendingSeq(), pending.pendingEventId(),
                        GENESIS_HASH, pending.baseHash(), "[COMPROMISED] " + lastIntegrityMessage);
            }

            boolean baseMatchesDb = pending.baseSeq() == 0L
                    ? dbMaxSeq == 0L
                    : (dbMaxSeq >= pending.baseSeq()
                    && HashUtil.constantTimeEquals(ordered.get((int) pending.baseSeq() - 1).getCurrentHash(), pending.baseHash()));

            if (allowPromotePendingOnStartup
                    && dbMaxSeq == pending.pendingSeq()
                    && dbTip != null
                    && HashUtil.constantTimeEquals(dbTip.getCurrentHash(), pending.pendingHash())
                    && HashUtil.constantTimeEquals(dbTip.getEventId(), pending.pendingEventId())
                    && (pending.baseSeq() == 0L
                    || HashUtil.constantTimeEquals(ordered.get((int) pending.baseSeq() - 1).getCurrentHash(), pending.baseHash()))) {
                try {
                    checkpointService.writeFinalizedCheckpoint(dbTip.getSeqNumber(), dbTip.getEventId(), dbTip.getCurrentHash());
                    checkpointService.deletePendingIntentIfPresent();
                    integrityState = AuditIntegrityState.HEALTHY;
                    lastIntegrityMessage = "Verified " + checked + " chained audit records from genesis (reconciled interrupted commit #" + dbTip.getSeqNumber() + ").";
                    return validResponse(ordered.size(), checked, lastIntegrityMessage);
                } catch (IOException | RuntimeException ex) {
                    latchCheckpointFinalizationFailure(
                            "Failed promoting reconciled audit checkpoint at sequence #" + dbTip.getSeqNumber(),
                            ex
                    );
                    return invalidResponse(ordered.size(), checked, dbTip.getSeqNumber(), dbTip.getEventId(),
                            pending.pendingHash(), dbTip.getCurrentHash(), "[COMPROMISED] " + lastIntegrityMessage);
                }
            }

            if (checkpointOpt.isPresent() && dbMaxSeq == checkpointOpt.get().checkpointSeq() && baseMatchesDb) {
                integrityState = AuditIntegrityState.UNRESOLVED_PENDING_APPEND;
                lastIntegrityMessage = "Unresolved interrupted audit append at sequence #" + pending.pendingSeq()
                        + " (" + pending.pendingEventId() + "); database contains committed entries through #" + dbMaxSeq;
                return invalidResponse(
                        ordered.size(),
                        checked,
                        pending.pendingSeq(),
                        pending.pendingEventId(),
                        pending.pendingHash(),
                        dbTip != null ? dbTip.getCurrentHash() : GENESIS_HASH,
                        "[UNRESOLVED_PENDING_APPEND] " + lastIntegrityMessage
                );
            }

            if (checkpointOpt.isEmpty() && dbMaxSeq == 0L && pending.baseSeq() == 0L) {
                integrityState = AuditIntegrityState.UNRESOLVED_PENDING_APPEND;
                lastIntegrityMessage = "Unresolved interrupted genesis audit append at sequence #1 (" + pending.pendingEventId() + ")";
                return invalidResponse(
                        ordered.size(),
                        checked,
                        pending.pendingSeq(),
                        pending.pendingEventId(),
                        pending.pendingHash(),
                        GENESIS_HASH,
                        "[UNRESOLVED_PENDING_APPEND] " + lastIntegrityMessage
                );
            }

            integrityState = AuditIntegrityState.COMPROMISED;
            lastIntegrityMessage = "Database tip (#" + dbMaxSeq + ") conflicts with preserved pending audit intent (#"
                    + pending.pendingSeq() + ", " + pending.pendingEventId() + ")";
            return invalidResponse(
                    ordered.size(),
                    checked,
                    pending.pendingSeq(),
                    pending.pendingEventId(),
                    pending.pendingHash(),
                    dbTip != null ? dbTip.getCurrentHash() : GENESIS_HASH,
                    "[COMPROMISED] " + lastIntegrityMessage
            );
        }

        if (checkpointOpt.isEmpty()) {
            if (ordered.isEmpty()) {
                integrityState = AuditIntegrityState.HEALTHY;
                lastIntegrityMessage = "Verified 0 chained audit records from genesis.";
                return validResponse(0, 0, lastIntegrityMessage);
            }
            integrityState = AuditIntegrityState.COMPROMISED;
            lastIntegrityMessage = "Missing authenticated audit checkpoint for non-empty audit log (" + ordered.size() + " entries)";
            return invalidResponse(
                    ordered.size(),
                    checked,
                    1L,
                    ordered.get(0).getEventId(),
                    null,
                    dbTip.getCurrentHash(),
                    "[COMPROMISED] " + lastIntegrityMessage
            );
        }

        AuditCheckpointService.FinalizedCheckpoint checkpoint = checkpointOpt.get();
        if (ordered.isEmpty()) {
            integrityState = AuditIntegrityState.COMPROMISED;
            lastIntegrityMessage = "Audit log table truncated (database has 0 entries; checkpoint expects sequence #" + checkpoint.checkpointSeq() + ")";
            return invalidResponse(
                    0,
                    0,
                    1L,
                    checkpoint.checkpointEventId(),
                    checkpoint.checkpointHash(),
                    GENESIS_HASH,
                    "[COMPROMISED] " + lastIntegrityMessage
            );
        }
        if (dbMaxSeq < checkpoint.checkpointSeq()) {
            integrityState = AuditIntegrityState.COMPROMISED;
            lastIntegrityMessage = "Audit tail truncation or DB rollback detected (database ends at #" + dbMaxSeq
                    + ", authenticated checkpoint expects #" + checkpoint.checkpointSeq() + ")";
            return invalidResponse(
                    ordered.size(),
                    checked,
                    dbMaxSeq + 1L,
                    checkpoint.checkpointEventId(),
                    checkpoint.checkpointHash(),
                    dbTip.getCurrentHash(),
                    "[COMPROMISED] " + lastIntegrityMessage
            );
        }
        if (dbMaxSeq > checkpoint.checkpointSeq()) {
            integrityState = AuditIntegrityState.COMPROMISED;
            lastIntegrityMessage = "Unauthorized uncheckpointed audit entries detected beyond sequence #" + checkpoint.checkpointSeq()
                    + " (database reaches #" + dbMaxSeq + ")";
            AuditLogEntity extra = ordered.get((int) checkpoint.checkpointSeq());
            return invalidResponse(
                    ordered.size(),
                    checked,
                    extra.getSeqNumber(),
                    extra.getEventId(),
                    checkpoint.checkpointHash(),
                    dbTip.getCurrentHash(),
                    "[COMPROMISED] " + lastIntegrityMessage
            );
        }
        if (!HashUtil.constantTimeEquals(checkpoint.checkpointHash(), dbTip.getCurrentHash())
                || !HashUtil.constantTimeEquals(checkpoint.checkpointEventId(), dbTip.getEventId())) {
            integrityState = AuditIntegrityState.COMPROMISED;
            lastIntegrityMessage = "Audit chain-head hash mismatch against authenticated checkpoint at sequence #" + checkpoint.checkpointSeq();
            return invalidResponse(
                    ordered.size(),
                    checked,
                    checkpoint.checkpointSeq(),
                    dbTip.getEventId(),
                    checkpoint.checkpointHash(),
                    dbTip.getCurrentHash(),
                    "[COMPROMISED] " + lastIntegrityMessage
            );
        }

        integrityState = AuditIntegrityState.HEALTHY;
        lastIntegrityMessage = "Verified " + checked + " chained audit records from genesis and authenticated checkpoint #" + checkpoint.checkpointSeq() + ".";
        return validResponse(ordered.size(), checked, lastIntegrityMessage);
    }

    private AuditVerifyResponse validResponse(int totalEntries, int checkedEntries, String message) {
        return new AuditVerifyResponse(
                true,
                totalEntries,
                checkedEntries,
                null,
                null,
                null,
                null,
                recordedVerificationFailures.get(),
                message,
                LIMITATION_NOTICE,
                Instant.now()
        );
    }

    private AuditVerifyResponse invalidResponse(
            int totalEntries,
            int checkedEntries,
            Long firstMismatchSeq,
            String firstMismatchEventId,
            String expectedHash,
            String actualHash,
            String message
    ) {
        return new AuditVerifyResponse(
                false,
                totalEntries,
                checkedEntries,
                firstMismatchSeq,
                firstMismatchEventId,
                expectedHash,
                actualHash,
                recordedVerificationFailures.get(),
                message,
                LIMITATION_NOTICE,
                Instant.now()
        );
    }

    @Transactional
    public AuditVerifyResponse simulateTamperForDemo(Long seqNumber) {
        List<AuditLogEntity> ordered = auditLogRepository.findAllByOrderBySeqNumberAsc();
        if (ordered.isEmpty()) {
            throw new ResourceNotFoundException("No audit logs available to test tampering");
        }
        AuditLogEntity target = seqNumber == null
                ? ordered.get(ordered.size() - 1)
                : ordered.stream()
                .filter(e -> e.getSeqNumber() == seqNumber)
                .findFirst()
                .orElseThrow(() -> new ResourceNotFoundException("Audit sequence not found: " + seqNumber));

        if (!target.getDetail().endsWith(" [TAMPERED_DEMO]")) {
            target.setDetail(truncate(target.getDetail(), 480) + " [TAMPERED_DEMO]");
            auditLogRepository.save(target);
        }
        return verifyChain();
    }

    @Transactional
    public AuditVerifyResponse revertSimulatedTamperForDemo() {
        List<AuditLogEntity> ordered = auditLogRepository.findAllByOrderBySeqNumberAsc();
        for (AuditLogEntity entry : ordered) {
            if (entry.getDetail().endsWith(" [TAMPERED_DEMO]")) {
                entry.setDetail(entry.getDetail().substring(0, entry.getDetail().length() - " [TAMPERED_DEMO]".length()));
                auditLogRepository.save(entry);
            }
        }
        return verifyChainReadOnly();
    }

    public int getVerificationFailuresCount() {
        return recordedVerificationFailures.get();
    }

    public String computeHash(AuditLogEntity entry) {
        Map<String, Object> canonical = new LinkedHashMap<>();
        canonical.put("seqNumber", entry.getSeqNumber());
        canonical.put("eventId", entry.getEventId());
        canonical.put("actor", entry.getActor());
        canonical.put("action", entry.getAction());
        canonical.put("resource", entry.getResource());
        canonical.put("detail", entry.getDetail());
        canonical.put("eventTimestampUtc", entry.getEventTimestampUtc().truncatedTo(ChronoUnit.MILLIS).toString());
        canonical.put("prevHash", entry.getPrevHash());
        return HashUtil.sha256Hex(CanonicalJsonUtil.toCanonicalJson(canonical));
    }

    private String truncate(String s, int max) {
        if (s == null) {
            return "";
        }
        return s.length() <= max ? s : s.substring(0, max);
    }
}
