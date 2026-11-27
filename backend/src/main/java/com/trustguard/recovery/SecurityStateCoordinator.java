package com.trustguard.recovery;

import com.trustguard.exception.ServiceUnavailableRecoveryException;
import org.springframework.stereotype.Component;

import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.Supplier;

/**
 * Global Level-1 read/write coordinator synchronizing ProtectedKeyStore mutations, resource access/re-wrapping,
 * messaging key usage/erasure, backups, and staged restorations strictly outside database transactions.
 */
@Component
public class SecurityStateCoordinator {

    private final ReentrantReadWriteLock rwLock = new ReentrantReadWriteLock(true);
    private final StartupRecoveryState recoveryState;

    public SecurityStateCoordinator(StartupRecoveryState recoveryState) {
        this.recoveryState = recoveryState;
    }

    public <T> T withReadLock(Supplier<T> action) {
        ensureOperationalUnlocked();
        Lock readLock = rwLock.readLock();
        readLock.lock();
        try {
            ensureOperationalUnlocked();
            return action.get();
        } finally {
            readLock.unlock();
        }
    }

    public void runWithReadLock(Runnable action) {
        withReadLock(() -> {
            action.run();
            return null;
        });
    }

    public <T> T withWriteLock(Supplier<T> action) {
        ensureOperationalUnlocked();
        Lock writeLock = rwLock.writeLock();
        writeLock.lock();
        try {
            ensureOperationalUnlocked();
            return action.get();
        } finally {
            writeLock.unlock();
        }
    }

    public void runWithWriteLock(Runnable action) {
        withWriteLock(() -> {
            action.run();
            return null;
        });
    }

    /**
     * Exclusive coordinator lock intended solely for startup reconciliation and explicit recovery execution,
     * remaining callable even while {@link StartupRecoveryState#isFailedRecoveryLocked()} is active.
     */
    public <T> T withRecoveryWriteLock(Supplier<T> action) {
        Lock writeLock = rwLock.writeLock();
        writeLock.lock();
        try {
            return action.get();
        } finally {
            writeLock.unlock();
        }
    }

    public void runWithRecoveryWriteLock(Runnable action) {
        withRecoveryWriteLock(() -> {
            action.run();
            return null;
        });
    }

    private void ensureOperationalUnlocked() {
        if (recoveryState.isFailedRecoveryLocked()) {
            throw new ServiceUnavailableRecoveryException(
                    "RECOVERY_FAILED_LOCKED",
                    "Service blocked in failed-recovery state until a verified recovery completes: "
                            + recoveryState.getStatusReason()
            );
        }
    }
}
