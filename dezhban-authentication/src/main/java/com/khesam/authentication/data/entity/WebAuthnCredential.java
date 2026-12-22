package com.khesam.authentication.data.entity;

import com.khesam.authentication.api.WebAuthn.Denied;
import jakarta.persistence.*;

import java.time.Instant;

@Entity
@Table(name = "WEBAUTHN_CREDENTIAL")
public class WebAuthnCredential {
    @Column(updatable = false) private String method = "WEBAUTHN";
    @Column(name = "CREDENTIAL_ID", length = 1023, updatable = false) private byte[] credentialId;
    @Column(name = "KEY_FINGERPRINT", length = 32, updatable = false) private byte[] fingerprint;
    @Lob @Column(name = "PUBLIC_KEY_COSE", updatable = false) private byte[] publicKey;
    @Column(updatable = false) private int algorithm = -7;
    @Column(name = "SIGN_COUNT") private long count;
    @Column(name = "UV_INITIALIZED", updatable = false) private int verified = 1;
    @Column(name = "BACKUP_ELIGIBLE", updatable = false) private int eligible;
    @Column(name = "BACKUP_STATE", updatable = false) private int backedUp;
    @Column(length = 16, updatable = false) private byte[] aaguid;
    @Column(updatable = false) private String label;
    @Column(name = "FORMAT_CODE", updatable = false) private String format = "packed";
    @Column(name = "PROFILE_ID", updatable = false) private String profile;
    @Column(name = "POLICY_VERSION", updatable = false) private String policy;

    @Id @Column(name = "AUTHENTICATOR_ID") private long id;
    @Column(name = "CREATED_AT", updatable = false) private Instant created;
    @Column(name = "LAST_USED_AT") private Instant lastUsed;
    @Version private long version;

    protected WebAuthnCredential() {}

    public WebAuthnCredential(long id, Instant now, byte[] credentialId, byte[] fingerprint, byte[] publicKey,
                              byte[] aaguid, String profile, String policy, long count) {
        this.id = id;
        this.created = now;
        this.credentialId = credentialId;
        this.fingerprint = fingerprint;
        this.publicKey = publicKey;
        this.aaguid = aaguid;
        this.profile = profile;
        this.policy = policy;
        this.label = "Device " + id;
        this.count = count;
    }

    public void advance(long next, Instant now) {
        // Some authenticators never count. Once counting starts, even a return to zero is suspicious.
        if (next <= count && (count != 0 || next != 0)) throw new Denied();
        count = next;
        lastUsed = now;
    }

    public long id() { return id; }
    public long count() { return count; }
    public Instant created() { return created; }
    public Instant lastUsed() { return lastUsed; }
    public String label() { return label; }
    public String profile() { return profile; }
    public byte[] fingerprint() { return fingerprint; }
}
