package com.khesam.authentication.data.entity;

import com.khesam.authentication.api.*;
import com.khesam.authentication.domain.AuthenticatorPolicy;
import com.khesam.identity.api.AccountType;
import com.khesam.identity.api.AccountView;
import jakarta.persistence.*;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import java.time.Instant;

import static com.khesam.authentication.api.AuthenticatorStatus.*;

@Entity
@Table(name = "AUTHENTICATOR")
@EntityListeners(AuditingEntityListener.class)
public class AuthenticatorEntity {
    // Scalar ownership keeps identity's persistence model private. Oracle verifies the pair.
    @Column(name = "USER_ID", nullable = false, updatable = false)
    private long userId;

    @Enumerated(EnumType.STRING)
    @Column(name = "USER_TYPE", length = 30, nullable = false, updatable = false)
    private AccountType userType;

    @Enumerated(EnumType.STRING)
    @Column(name = "METHOD", length = 30, nullable = false, updatable = false)
    private AuthenticatorMethod method;

    @Enumerated(EnumType.STRING)
    @Column(name = "STATUS", length = 16, nullable = false)
    private AuthenticatorStatus status;

    @Column(name = "REVOKED_AT")
    private Instant revokedAt;

    @Id
    @GeneratedValue(strategy = GenerationType.SEQUENCE, generator = "AUTHENTICATOR")
    @SequenceGenerator(name = "AUTHENTICATOR", sequenceName = "AUTHENTICATOR_SEQ", allocationSize = 50)
    @Column(name = "ID")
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

    protected AuthenticatorEntity() {}

    public AuthenticatorEntity(AccountView owner, AuthenticatorMethod method) {
        AuthenticatorPolicy.requireAllowed(owner.type(), method);
        this.userId = owner.id();
        this.userType = owner.type();
        this.method = method;
        this.status = ACTIVE;
    }

    public AuthenticatorView view() {
        return new AuthenticatorView(id, userId, userType, method, status, createdAt, modifiedAt, revokedAt, version);
    }

    public void transition(AuthenticatorStatus target, Instant now) {
        AuthenticatorPolicy.requireTransition(status, target);
        status = target;
        if (target == REVOKED) revokedAt = now;
    }
}
