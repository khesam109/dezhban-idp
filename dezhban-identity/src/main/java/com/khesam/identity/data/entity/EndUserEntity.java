package com.khesam.identity.data.entity;

import com.khesam.identity.api.AccountType;
import com.khesam.identity.api.AccountView;
import jakarta.persistence.*;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import org.hibernate.annotations.DynamicUpdate;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.NumericBooleanConverter;
import org.hibernate.type.SqlTypes;

import java.time.Instant;
import java.util.UUID;

@Entity
// Activation during offline import has no privilege to update NOT_BEFORE.
@DynamicUpdate
@Table(name = "END_USER")
@EntityListeners(AuditingEntityListener.class)
public class EndUserEntity {

    @JdbcTypeCode(SqlTypes.VARCHAR)
    @Column(name = "SUBJECT", length = 36, nullable = false, updatable = false)
    private UUID subject;

    @Column(name = "USERNAME", length = 100, nullable = false, updatable = false)
    private String username;

    @Enumerated(EnumType.STRING)
    @Column(name = "USER_TYPE", length = 30, nullable = false, updatable = false)
    private AccountType type;

    @Convert(converter = NumericBooleanConverter.class)
    @Column(name = "ENABLED", nullable = false)
    private boolean enabled;

    @Id
    @GeneratedValue(strategy = GenerationType.SEQUENCE, generator = "END_USER")
    @SequenceGenerator(name = "END_USER", sequenceName = "END_USER_SEQ", allocationSize = 50)
    @Column(name = "ID")
    private Long id;

    @CreatedDate
    @Column(name = "CREATED_AT", nullable = false, updatable = false)
    private Instant createdAt;

    @LastModifiedDate
    @Column(name = "MODIFIED_AT")
    private Instant modifiedAt;

    @Column(name = "NOT_BEFORE")
    private Instant notBefore;

    @Version
    @Column(name = "VERSION", nullable = false)
    private Long version;

    protected EndUserEntity() {}

    public EndUserEntity(String username, AccountType type) {
        this.subject = UUID.randomUUID();
        this.username = username;
        this.type = type;
    }

    public AccountView view() {
        return new AccountView(id, subject, type, enabled, notBefore, version);
    }

    public void activate() {
        enabled = true;
    }

    public void suspend(Instant cutoff) {
        enabled = false;
        invalidateBefore(cutoff);
    }

    public void invalidateBefore(Instant cutoff) {
        // A clock correction must never make older credentials eligible again.
        if (notBefore == null || cutoff.isAfter(notBefore)) {
            notBefore = cutoff;
        }
    }
}
