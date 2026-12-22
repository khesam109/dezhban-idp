package com.khesam.authentication.data.entity;

import com.khesam.authentication.api.HardwareTokens.Format;
import com.khesam.authentication.domain.HardwareDenial;
import jakarta.persistence.*;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.UUID;

import static com.khesam.authentication.domain.LoginReason.*;

@Entity
@Table(name = "HARDWARE_TOKEN_CHALLENGE")
public class HardwareChallenge {
    private static final SecureRandom RANDOM = new SecureRandom();

    @Column(name = "CHALLENGE", length = 32, updatable = false) private byte[] challenge;
    @Column(name = "BINDING_DIGEST", length = 32, updatable = false) private byte[] binding;
    @Column(name = "CORRELATION_ID", length = 36, updatable = false) private String flow;
    @Column(name = "PURPOSE", length = 24, updatable = false) private String purpose = "SOKAN_LOGIN";
    @Enumerated(EnumType.STRING)
    @Column(name = "SIGNATURE_FORMAT", length = 16, updatable = false) private Format format;
    @Column(name = "POLICY_VERSION", length = 64, updatable = false) private String policy;

    @Id @Column(name = "ID", length = 36) private String id;
    @Column(name = "CREATED_AT", updatable = false) private Instant created;
    @Column(name = "EXPIRES_AT", updatable = false) private Instant expires;
    @Column(name = "CONSUMED_AT") private Instant consumed;
    @Version private long version;

    protected HardwareChallenge() {}

    public HardwareChallenge(UUID flow, byte[] binding, Format format, String policy, Instant now) {
        id = UUID.randomUUID().toString();
        created = now;
        expires = now.plusSeconds(120);
        this.flow = flow.toString();
        this.binding = binding.clone();
        this.format = format;
        this.policy = policy;
        challenge = new byte[32];
        RANDOM.nextBytes(challenge);
    }

    /** Caller holds the row lock. Foreign browser submissions cannot invalidate the owner's challenge. */
    public void consume(UUID correlation, byte[] digest, Format expected, String revision, Instant now) {
        if (consumed != null || !now.isBefore(expires) || now.isBefore(created)
                || !flow.equals(correlation.toString()) || !MessageDigest.isEqual(binding, digest)
                || !"SOKAN_LOGIN".equals(purpose) || format != expected || !policy.equals(revision)) {
            throw new HardwareDenial(INVALID_CHALLENGE);
        }
        consumed = now;
    }

    public String id() { return id; }
    public String flow() { return flow; }
    public Format format() { return format; }
    public String policy() { return policy; }
    public byte[] challenge() { return challenge.clone(); }
    public Instant created() { return created; }
    public Instant expires() { return expires; }
}
