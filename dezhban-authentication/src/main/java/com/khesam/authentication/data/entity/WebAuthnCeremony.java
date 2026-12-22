package com.khesam.authentication.data.entity;

import com.khesam.authentication.api.MobilePrincipal;
import com.khesam.authentication.api.WebAuthn.Denied;
import jakarta.persistence.*;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "WEBAUTHN_CEREMONY")
public class WebAuthnCeremony {
    private static final SecureRandom RANDOM = new SecureRandom();

    @Column(updatable = false) private String purpose;
    @Column(updatable = false, length = 32) private byte[] challenge;
    @Column(name = "BINDING_DIGEST", updatable = false, length = 32) private byte[] binding;
    @Column(name = "CORRELATION_ID", updatable = false) private String correlation;
    @Column(name = "POLICY_VERSION", updatable = false) private String policy;
    @Column(name = "USER_ID", updatable = false) private Long userId;
    @Column(name = "LOGIN_ATTEMPT_ID", updatable = false) private String attempt;

    @Id private String id;
    @Column(name = "CREATED_AT", updatable = false) private Instant created;
    @Column(name = "EXPIRES_AT", updatable = false) private Instant expires;
    @Column(name = "CONSUMED_AT") private Instant consumed;
    @Version private long version;

    protected WebAuthnCeremony() {}

    public WebAuthnCeremony(String purpose, MobilePrincipal owner, UUID correlation, byte[] binding,
                            String policy, Instant now) {
        id = UUID.randomUUID().toString();
        created = now;
        expires = now.plusSeconds(120);
        this.purpose = purpose;
        this.binding = binding.clone();
        this.correlation = correlation.toString();
        this.policy = policy;
        challenge = new byte[32];
        RANDOM.nextBytes(challenge);
        if (owner != null) {
            userId = owner.userId();
            attempt = owner.attemptId().toString();
        }
    }

    /** Caller holds the row lock. Check the deadline after any lock wait. */
    public void consume(String expected, MobilePrincipal owner, UUID flow, byte[] digest, String version, Instant now) {
        if (consumed != null || !now.isBefore(expires) || now.isBefore(created)
                || !purpose.equals(expected) || !policy.equals(version) || !correlation.equals(flow.toString())
                || !MessageDigest.isEqual(binding, digest)
                || (owner == null ? userId != null : userId == null || owner.userId() != userId
                    || !owner.attemptId().toString().equals(attempt))) throw new Denied();
        consumed = now;
    }

    public String id() { return id; }
    public byte[] challenge() { return challenge.clone(); }
    public Instant created() { return created; }
    public Instant expires() { return expires; }
}
