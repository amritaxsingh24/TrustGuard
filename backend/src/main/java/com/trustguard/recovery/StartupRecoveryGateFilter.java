package com.trustguard.recovery;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustguard.exception.ApiErrorResponse;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Instant;

/**
 * Defense-in-depth HTTP readiness gate blocking all requests with 503 Service Unavailable
 * during startup reconciliation and while the system is locked in a failed-recovery state.
 */
@Component
public class StartupRecoveryGateFilter extends OncePerRequestFilter {

    private final StartupRecoveryState recoveryState;
    private final ObjectMapper objectMapper;

    public StartupRecoveryGateFilter(StartupRecoveryState recoveryState, ObjectMapper objectMapper) {
        this.recoveryState = recoveryState;
        this.objectMapper = objectMapper;
    }

    @Override
    protected boolean shouldNotFilterAsyncDispatch() {
        return false;
    }

    @Override
    protected boolean shouldNotFilterErrorDispatch() {
        return false;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        StartupRecoveryState.ReadinessSnapshot state = recoveryState.snapshot();
        if (!state.ready()) {
            String code = state.failedRecoveryLocked()
                    ? "RECOVERY_FAILED_LOCKED"
                    : "SERVICE_RECOVERING";
            response.setStatus(HttpServletResponse.SC_SERVICE_UNAVAILABLE);
            response.setHeader("Retry-After", "5");
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            ApiErrorResponse err = new ApiErrorResponse(
                    Instant.now(),
                    HttpStatus.SERVICE_UNAVAILABLE.value(),
                    HttpStatus.SERVICE_UNAVAILABLE.getReasonPhrase(),
                    code,
                    state.statusReason(),
                    request.getRequestURI(),
                    null
            );
            objectMapper.writeValue(response.getWriter(), err);
            return;
        }
        filterChain.doFilter(request, response);
    }
}
