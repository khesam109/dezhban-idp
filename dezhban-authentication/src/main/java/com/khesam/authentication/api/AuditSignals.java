package com.khesam.authentication.api;

/** No identifiers cross the boundary into operational telemetry. */
@FunctionalInterface
public interface AuditSignals {
    enum Failure { LOGIN_UNCONFIRMED, SESSION_UNCONFIRMED, MARKER_FAILED, RESTRICTED_LOG_FAILED }
    void failed(Failure failure);
}
