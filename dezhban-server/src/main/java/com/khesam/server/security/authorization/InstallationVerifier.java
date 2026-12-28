package com.khesam.server.security.authorization;

import java.security.PublicKey;
import java.util.UUID;

/**
 * Production gate. No implementation ships in the application. An approved verifier must validate
 * Android hardware attestation, release identity, anti-relay binding and installation continuity.
 * Policy reads are local snapshots. Only attest and association checks may perform remote work.
 */
public interface InstallationVerifier {
    record Policy(String profile, String version) {}
    Policy current(UUID registration);
    UUID attest(UUID registration, Policy policy, byte[] challenge, PublicKey installationKey, byte[] evidence);
    // A valid chain for another handset is insufficient. Production must establish co-residence
    // with this installation and (on return) the enrolled credential, including key separation.
    default boolean attestProof(UUID registration, Policy policy, UUID tag, PublicKey installation,
                                String handle, byte[] challenge, PublicKey proofKey, byte[] evidence) {
        return false;
    }

    boolean associates(UUID registration, Policy policy, UUID tag, String installationSpki,
                       String credentialHandle, String enrollmentSpki);
}
