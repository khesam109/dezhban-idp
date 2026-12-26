package com.khesam.grants.api;

import java.time.Instant;
import java.util.*;

/** Server-owned transaction state. Binary fields use canonical unpadded base64url at the module boundary. */
public interface NativeFlowStore {
    enum Purpose { ENROLL, SIGN_IN }
    record Flow(UUID id, Instant created, Instant expires, Purpose purpose, UUID registration, long revision,
                String nonce, String digest, String profile, String policy, UUID tag, String spki,
                UUID browserGrant, boolean reserved, UUID challenge) {
        @Override public String toString() { return "Flow[redacted]"; }
    }
    record Issuance(UUID grant, GrantStore.Proof proof, long keyVersion, String binding, String audience,
                    Set<String> scopes, GrantStore.Access access) {
        public Issuance { scopes = Set.copyOf(scopes); }
    }

    void create(Flow flow);
    Optional<Flow> find(UUID id);
    void verify(Flow flow, UUID tag, String spki, String evidenceDigest);
    void link(Flow flow, GrantStore.Grant grant, String code);
    Optional<GrantStore.Proof> password(Flow flow, String codeDigest);
    void reserve(Flow flow);
    void attach(Flow flow, UUID challenge);
    void lockEnrollment(Flow flow, UUID attempt);
    void lockClient(Flow flow);
    void issue(Flow flow, Issuance issuance);
}
