package com.trustguard.recovery;

import com.trustguard.audit.AuditLogService;
import com.trustguard.messaging.SecureMessagingService;
import com.trustguard.security.JwtService;
import org.springframework.context.SmartLifecycle;
import org.springframework.core.Ordered;
import org.springframework.stereotype.Component;

import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Runs deterministic journal crash-recovery, startup orphaned-ephemeral-key cleanup,
 * and post-recovery JWT signing key loading before embedded Tomcat opens HTTP traffic
 * and before {@code DataInitializer} runs.
 */
@Component
public class StartupRecoveryLifecycle implements SmartLifecycle {

    private final SecurityStateCoordinator coordinator;
    private final RestoreJournalManager restoreJournalManager;
    private final SecureMessagingService secureMessagingService;
    private final JwtService jwtService;
    private final AuditLogService auditLogService;
    private final StartupRecoveryState recoveryState;
    private final AtomicBoolean running = new AtomicBoolean(false);

    public StartupRecoveryLifecycle(
            SecurityStateCoordinator coordinator,
            RestoreJournalManager restoreJournalManager,
            SecureMessagingService secureMessagingService,
            JwtService jwtService,
            AuditLogService auditLogService,
            StartupRecoveryState recoveryState
    ) {
        this.coordinator = coordinator;
        this.restoreJournalManager = restoreJournalManager;
        this.secureMessagingService = secureMessagingService;
        this.jwtService = jwtService;
        this.auditLogService = auditLogService;
        this.recoveryState = recoveryState;
    }

    @Override
    public void start() {
        recoveryState.resetForStartup();
        try {
            coordinator.runWithRecoveryWriteLock(() -> {
                restoreJournalManager.reconcilePendingRestoreJournals();
                secureMessagingService.reconcileOrphanedEphemeralKeys();
                jwtService.initializeOrReloadSigningKeyAfterRecovery();
                auditLogService.reconcileAndVerifyOnStartup();
                recoveryState.markReady();
            });
            running.set(true);
        } catch (Throwable ex) {
            recoveryState.markFailedRecovery(ex.getMessage());
            if (ex instanceof Error err) {
                throw err;
            }
            if (ex instanceof RuntimeException rt) {
                throw rt;
            }
            throw new IllegalStateException("Startup recovery failed", ex);
        }
    }

    @Override
    public void stop() {
        running.set(false);
    }

    @Override
    public boolean isRunning() {
        return running.get();
    }

    @Override
    public int getPhase() {
        // Strictly earlier than Spring Boot's WebServerStartStopLifecycle so Tomcat is not accepting requests yet
        return Ordered.HIGHEST_PRECEDENCE + 1000;
    }
}
