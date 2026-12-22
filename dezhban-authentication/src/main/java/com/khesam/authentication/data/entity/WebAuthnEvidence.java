package com.khesam.authentication.data.entity;

import jakarta.persistence.*;
import org.hibernate.annotations.Immutable;

@Entity
@Immutable
@Table(name = "WEBAUTHN_EVIDENCE")
public class WebAuthnEvidence {
    @Lob @Column(name = "ATTESTATION_OBJECT") private byte[] attestation;
    @Lob @Column(name = "CLIENT_DATA_JSON") private byte[] clientData;
    @Column(name = "ROOT_FINGERPRINT", length = 32) private byte[] root;
    @Column(name = "METADATA_REF") private String metadata;

    @Id @Column(name = "AUTHENTICATOR_ID") private long id;

    protected WebAuthnEvidence() {}

    public WebAuthnEvidence(long id, byte[] attestation, byte[] clientData, byte[] root, String metadata) {
        this.id = id;
        this.attestation = attestation;
        this.clientData = clientData;
        this.root = root;
        this.metadata = metadata;
    }

    public byte[] attestation() { return attestation; }
    public byte[] root() { return root; }
}
