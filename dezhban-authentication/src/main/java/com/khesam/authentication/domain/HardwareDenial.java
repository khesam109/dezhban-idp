package com.khesam.authentication.domain;

/** Internal audit classification. Never include a certificate or a vendor response in an exception. */
public final class HardwareDenial extends RuntimeException {
    private final LoginReason reason;

    public HardwareDenial(LoginReason reason) {
        super(reason.name());
        this.reason = reason;
    }

    public LoginReason reason() { return reason; }
}
