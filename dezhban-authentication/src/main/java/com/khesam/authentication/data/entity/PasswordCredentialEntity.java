package com.khesam.authentication.data.entity;

import com.khesam.authentication.api.AuthenticatorMethod;
import jakarta.persistence.*;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import java.time.Instant;

@Entity
@Table(name = "PASSWORD_CREDENTIAL")
@EntityListeners(AuditingEntityListener.class)
public class PasswordCredentialEntity {
    @Enumerated(EnumType.STRING)
    @Column(name = "METHOD", length = 30, nullable = false, updatable = false)
    private AuthenticatorMethod method = AuthenticatorMethod.PASSWORD;

    @Column(name = "PASSWORD_SET_AT", updatable = false)
    private Instant passwordSetAt;

    @Column(name = "PASSWORD_HASH", length = 512, nullable = false)
    private String verifier;

    @Id
    @Column(name = "AUTHENTICATOR_ID")
    private Long id;

    @CreatedDate
    @Column(name = "CREATED_AT", nullable = false, updatable = false)
    private Instant createdAt;

    @LastModifiedDate
    @Column(name = "MODIFIED_AT")
    private Instant modifiedAt;

    @Version
    @Column(name = "VERSION", nullable = false)
    private Long version;

    protected PasswordCredentialEntity() {}

    public PasswordCredentialEntity(long id, String verifier, Instant passwordSetAt) {
        this.id = id;
        this.verifier = verifier;
        this.passwordSetAt = passwordSetAt;
    }

    public String verifier() { return verifier; }
    public long version() { return version; }

    public void upgrade(String newVerifier) {
        // Re-encoding the same password must preserve the original password age.
        verifier = newVerifier;
    }
}
