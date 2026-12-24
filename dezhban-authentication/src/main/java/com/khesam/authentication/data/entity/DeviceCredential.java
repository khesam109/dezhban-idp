package com.khesam.authentication.data.entity;

import com.khesam.authentication.api.DeviceBound.*;
import com.khesam.authentication.api.AuthenticatorView;
import com.khesam.authentication.security.devicebound.DeviceProfile;
import jakarta.persistence.*;
import org.hibernate.annotations.DynamicUpdate;
import java.time.Instant;
import java.util.UUID;

import static com.khesam.authentication.security.devicebound.DeviceProof.*;

@Entity
@DynamicUpdate
@Table(name = "DEVICE_BOUND_CREDENTIAL")
public class DeviceCredential {
    @Column(name = "METHOD") private String method = "DEVICE_BOUND";
    @Column(name = "CREDENTIAL_ID", length = 32) private byte[] handle;
    @Column(name = "CLIENT_REGISTRATION_ID") private String registration;
    @Enumerated(EnumType.STRING) @Column(name = "PLATFORM") private Platform platform;
    @Column(name = "LABEL") private String label;
    @Column(name = "ALGORITHM") private String algorithm = "ECDSA_P256_SHA256";
    @Column(name = "PUBLIC_KEY_SPKI", length = 256) private byte[] spki;
    @Column(name = "KEY_FINGERPRINT", length = 32) private byte[] fingerprint;
    @Column(name = "PROFILE_ID") private String profile;
    @Column(name = "POLICY_VERSION") private String version;
    @Column(name = "EVIDENCE_DIGEST", length = 32) private byte[] evidence;
    @Column(name = "TRUST_ANCHOR_SHA256", length = 32) private byte[] anchor;

    @Id @Column(name = "AUTHENTICATOR_ID") private long id;
    @Column(name = "CREATED_AT") private Instant created;
    @Column(name = "LAST_USED_AT") private Instant lastUsed;

    protected DeviceCredential() {}

    public DeviceCredential(AuthenticatorView row, UUID client, String label, byte[] key,
                            DeviceProfile policy, byte[] evidenceDigest, byte[] trustedAnchor) {
        id = row.id();
        created = row.createdAt();
        handle = random();
        registration = client.toString();
        platform = policy.platform();
        this.label = label;
        spki = key.clone();
        fingerprint = digest(key);
        profile = policy.id();
        version = policy.version();
        evidence = evidenceDigest.clone();
        anchor = trustedAnchor.clone();
    }

    public long id() { return id; }
    public UUID client() { return UUID.fromString(registration); }
    public String policyVersion() { return version; }
    public String handle() { return encode(handle); }
    public byte[] spki() { return spki.clone(); }

    public boolean trusted(DeviceProfile policy) {
        return profile.equals(policy.id()) && version.equals(policy.version())
                && platform == policy.platform() && policy.trusted(anchor.clone());
    }

    public void used(Instant now) {
        if (lastUsed == null || lastUsed.isBefore(now)) lastUsed = now;
    }

    public Device view(AuthenticatorView row) {
        return new Device(handle(), platform, label, created, lastUsed, row.status(), row.version());
    }
}
