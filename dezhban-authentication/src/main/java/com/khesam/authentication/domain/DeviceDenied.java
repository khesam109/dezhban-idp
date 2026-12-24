package com.khesam.authentication.domain;

/** One external denial regardless of key, account or trust status. Reason is for internal audit only. */
public final class DeviceDenied extends RuntimeException {
    private final LoginReason reason;

    public DeviceDenied(LoginReason reason) {
        super("Device operation denied");
        this.reason = reason;
    }

    public LoginReason reason() { return reason; }

    public static void require(boolean valid, LoginReason reason) {
        if (!valid) throw new DeviceDenied(reason);
    }
}
