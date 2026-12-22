package com.khesam.authentication.data.entity;

import jakarta.persistence.*;
import org.hibernate.annotations.Immutable;

import java.time.Instant;

@Entity
@Immutable
@Table(name = "HARDWARE_TOKEN_CREDENTIAL")
public class HardwareCredential {
    @Column(name = "METHOD", length = 30) private String method = "HARDWARE_TOKEN";
    @Lob @Column(name = "CERTIFICATE_DER") private byte[] certificate;
    @Column(name = "CERTIFICATE_SHA256", length = 32) private byte[] fingerprint;
    @Column(name = "PUBLIC_KEY_SHA256", length = 32) private byte[] keyFingerprint;
    @Column(name = "NOT_BEFORE") private Instant notBefore;
    @Column(name = "NOT_AFTER") private Instant notAfter;
    @Column(name = "TRUST_PROFILE", length = 64) private String profile;

    @Id @Column(name = "AUTHENTICATOR_ID") private long id;
    @Column(name = "CREATED_AT") private Instant created;
    @Column(name = "CREATED_BY", length = 100) private String operator;

    protected HardwareCredential() {}

    public HardwareCredential(long id, Instant created, String operator, byte[] certificate, byte[] fingerprint,
                              byte[] keyFingerprint, Instant notBefore, Instant notAfter, String profile) {
        this.id = id;
        this.created = created;
        this.operator = operator;
        this.certificate = certificate.clone();
        this.fingerprint = fingerprint.clone();
        this.keyFingerprint = keyFingerprint.clone();
        this.notBefore = notBefore;
        this.notAfter = notAfter;
        this.profile = profile;
    }

    public long id() { return id; }
    public Instant created() { return created; }
    public String profile() { return profile; }
    public Instant notBefore() { return notBefore; }
    public Instant notAfter() { return notAfter; }
    public byte[] certificate() { return certificate.clone(); }
    public byte[] fingerprint() { return fingerprint.clone(); }
    public byte[] keyFingerprint() { return keyFingerprint.clone(); }
}
