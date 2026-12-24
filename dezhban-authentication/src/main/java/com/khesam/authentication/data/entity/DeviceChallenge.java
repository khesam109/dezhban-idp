package com.khesam.authentication.data.entity;

import com.khesam.authentication.api.AuthenticatorView;
import com.khesam.authentication.api.DeviceBound.*;
import jakarta.persistence.*;
import org.hibernate.annotations.DynamicUpdate;

import java.security.MessageDigest;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

import static com.khesam.authentication.domain.DeviceDenied.require;
import static com.khesam.authentication.domain.LoginReason.*;
import static com.khesam.authentication.security.devicebound.DeviceProof.*;

@Entity
@DynamicUpdate
@Table(name = "DEVICE_BOUND_CHALLENGE")
public class DeviceChallenge {
    @Enumerated(EnumType.STRING) @Column(name = "PURPOSE") private Purpose purpose;
    @Column(name = "NONCE", length = 32) private byte[] nonce;
    @Column(name = "BINDING_DIGEST", length = 32) private byte[] bound;
    @Column(name = "CORRELATION_ID") private String correlation;
    @Column(name = "CLIENT_REGISTRATION_ID") private String client;
    @Column(name = "CLIENT_VERSION") private long revision;
    @Column(name = "PROFILE_ID") private String profile;
    @Column(name = "POLICY_VERSION") private String version;
    @Column(name = "PASSWORD_ATTEMPT_ID") private String password;
    @Column(name = "AUTHENTICATOR_ID") private Long key;
    @Column(name = "AUTHENTICATOR_VERSION") private Long keyVersion;

    @Id @Column(name = "ID") private String id;
    @Column(name = "CREATED_AT") private Instant created;
    @Column(name = "EXPIRES_AT") private Instant expires;
    @Column(name = "CONSUMED_AT") private Instant consumed;

    protected DeviceChallenge() {}

    public DeviceChallenge(Handoff flow, String policy, AuthenticatorView registration, Instant now) {
        id = UUID.randomUUID().toString();
        created = now;
        expires = now.plusSeconds(120);
        if (flow.deadline().isBefore(expires)) expires = flow.deadline().truncatedTo(ChronoUnit.MICROS);
        correlation = flow.context().correlationId().toString();
        nonce = random();
        bound = binding(flow);
        client = flow.registration().toString();
        revision = flow.revision();
        profile = flow.profile();
        version = policy;
        if (registration == null) {
            purpose = Purpose.ENROLL;
            password = flow.password().attemptId().toString();
            Instant limit = flow.password().authenticatedAt().plusSeconds(300);
            if (limit.isBefore(expires)) expires = limit;
        } else {
            purpose = Purpose.AUTHENTICATE;
            key = registration.id();
            keyVersion = registration.version();
        }
        checkTime(now);
    }

    public UUID id() { return UUID.fromString(id); }
    public Instant created() { return created; }
    public long key() { return key; }
    public long keyVersion() { return keyVersion; }
    public String version() { return version; }
    public boolean enrolling() { return purpose == Purpose.ENROLL; }

    public void checkTime(Instant now) {
        require(!now.isBefore(created) && now.isBefore(expires), STALE_PROOF);
    }

    public void check(Handoff flow, Purpose expected, Instant now) {
        require(consumed == null && purpose == expected && profile.equals(flow.profile())
                && client.equals(flow.registration().toString()) && revision == flow.revision()
                && correlation.equals(flow.context().correlationId().toString())
                && MessageDigest.isEqual(bound, binding(flow))
                && (enrolling() ? flow.password() != null && password.equals(flow.password().attemptId().toString())
                                : flow.password() == null), INVALID_CHALLENGE);
        checkTime(now);
    }

    public void consume(Handoff flow, Purpose expected, Instant now) {
        check(flow, expected, now);
        consumed = now;
    }

    // Same exact bytes at issuance and verification, including after an Oracle round trip.
    public Challenge challenge(String handle) {
        byte[] transcript = fields("ceremony", purpose, client, revision, id, created, expires, nonce,
                profile, version, bound, enrolling() ? "" : handle, enrolling() ? "" : keyVersion);
        return new Challenge(id(), expires, encode(transcript));
    }
}
