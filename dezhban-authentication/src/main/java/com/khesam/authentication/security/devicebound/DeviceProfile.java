package com.khesam.authentication.security.devicebound;

import com.khesam.authentication.api.DeviceBound.Platform;

import java.security.PublicKey;

/**
 * No production implementation is registered. Each approved profile must verify the chain,
 * app identity, challenge, exact signing key and hardware policy. Reject unverifiable claims.
 * The returned SHA-256 anchor is computed by the verifier, never supplied by the app.
 */
public interface DeviceProfile {
    String id();
    String version();
    Platform platform();
    byte[] attest(byte[] evidence, byte[] challenge, PublicKey signingKey);
    /** Local policy snapshot only. Never fetch network status under database locks. */
    boolean trusted(byte[] anchorFingerprint);
}
