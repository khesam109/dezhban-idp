package com.khesam.authentication.domain;

/** These codes are internal. The provider collapses denials to a generic response. */
public enum LoginReason {
    VERIFIED("SUCCESS"), UPGRADED("SUCCESS"),
    INVALID_CHALLENGE("FAILURE"), UNKNOWN_CREDENTIAL("FAILURE"), FORMAT_MISMATCH("FAILURE"), INVALID_SIGNATURE("FAILURE"),
    CERTIFICATE_INVALID("BLOCKED"), CERTIFICATE_REVOKED("BLOCKED"), STATUS_UNAVAILABLE("BLOCKED"),
    INVALID_ASSERTION("FAILURE"), UNKNOWN_USER("FAILURE"), INVALID_INPUT("FAILURE"), NO_PASSWORD("FAILURE"), WRONG_PASSWORD("FAILURE"),
    INELIGIBLE("BLOCKED"), LOCKED("BLOCKED"), STALE_PROOF("BLOCKED"), CAPACITY("BLOCKED"),
    INVALID_CREDENTIAL("ERROR"), SYSTEM_ERROR("ERROR");

    private final String outcome;

    LoginReason(String outcome) {
        this.outcome = outcome;
    }

    public String outcome() {
        return outcome;
    }
}
