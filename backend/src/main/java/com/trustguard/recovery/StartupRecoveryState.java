package com.trustguard.recovery;

import org.springframework.stereotype.Component;

/**
 * Tracks application readiness with respect to startup crash reconciliation and runtime restore state.
 * <p>
 * Remains not-ready (blocking HTTP traffic with 503) during startup reconciliation, active runtime restore
 * windows, and persistent failed-recovery lock states whenever an interrupted restore cannot safely complete
 * or roll back. Readiness returns only after verified completion.
 */
@Component
public class StartupRecoveryState {

    public record ReadinessSnapshot(boolean ready, boolean failedRecoveryLocked, String statusReason) {
    }

    private boolean ready = false;
    private boolean failedRecoveryLocked = false;
    private String statusReason = "Startup recovery has not completed";

    public synchronized boolean isReady() {
        return ready && !failedRecoveryLocked;
    }

    public synchronized boolean isFailedRecoveryLocked() {
        return failedRecoveryLocked;
    }

    public synchronized String getStatusReason() {
        return statusReason;
    }

    public synchronized ReadinessSnapshot snapshot() {
        return new ReadinessSnapshot(ready && !failedRecoveryLocked, failedRecoveryLocked, statusReason);
    }

    public synchronized void resetForStartup() {
        ready = false;
        failedRecoveryLocked = false;
        statusReason = "Startup recovery in progress";
    }

    public synchronized void markRecovering(String reason) {
        ready = false;
        if (!failedRecoveryLocked) {
            statusReason = (reason == null || reason.isBlank()) ? "Recovery in progress" : reason;
        }
    }

    public synchronized void markReady() {
        failedRecoveryLocked = false;
        ready = true;
        statusReason = "READY";
    }

    public synchronized void markFailedRecovery(String reason) {
        ready = false;
        failedRecoveryLocked = true;
        statusReason = (reason == null || reason.isBlank())
                ? "Interrupted restore could not safely complete or roll back"
                : reason;
    }
}
