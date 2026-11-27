package com.trustguard.exception;

import org.springframework.http.HttpStatus;

public class AuditIntegrityException extends TrustGuardException {
    public AuditIntegrityException(String code, String message) {
        super(HttpStatus.CONFLICT, code, message);
    }
}
