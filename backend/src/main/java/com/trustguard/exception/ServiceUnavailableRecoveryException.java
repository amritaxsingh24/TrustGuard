package com.trustguard.exception;

import org.springframework.http.HttpStatus;

public class ServiceUnavailableRecoveryException extends TrustGuardException {
    public ServiceUnavailableRecoveryException(String code, String message) {
        super(HttpStatus.SERVICE_UNAVAILABLE, code, message);
    }
}
