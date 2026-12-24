package com.khesam.authentication.data.entity;

import com.khesam.authentication.api.LoginContext;
import com.khesam.authentication.domain.LoginReason;
import jakarta.persistence.*;
import org.hibernate.annotations.Immutable;

import java.time.Instant;
import java.util.UUID;

@Entity
@Immutable
@Table(name = "LOGIN_ATTEMPT")
public class LoginAttemptEntity {
    @Column(name = "STARTED_AT", nullable = false)
    private Instant startedAt;
    @Column(name = "USER_ID")
    private Long userId;
    @Column(name = "AUTHENTICATOR_ID")
    private Long authenticatorId;
    @Column(name = "OAUTH_CLIENT_ID", length = 100)
    private String clientId;
    @Column(name = "METHOD", length = 30, nullable = false)
    private String method = "PASSWORD";
    @Column(name = "OUTCOME", length = 20, nullable = false)
    private String outcome;
    @Column(name = "REASON_CODE", length = 48, nullable = false)
    private String reason;
    @Column(name = "CORRELATION_ID", length = 36, nullable = false)
    private String correlationId;
    @Column(name = "SOURCE_TAG", length = 32)
    private byte[] sourceTag;

    @Id
    @Column(name = "ID", length = 36)
    private String id;
    @Column(name = "CREATED_AT", nullable = false)
    private Instant createdAt;

    protected LoginAttemptEntity() {}

    public static LoginAttemptEntity device(UUID id, LoginContext context, Instant start, Instant end,
                                            Long userId, Long keyId, LoginReason reason) {
        var row = new LoginAttemptEntity(id, context, start, end, userId, keyId, reason);
        row.method = "DEVICE_BOUND";
        return row;
    }

    public static LoginAttemptEntity hardware(UUID id, LoginContext context, Instant start, Instant end,
                                              Long userId, Long keyId, LoginReason reason) {
        var row = new LoginAttemptEntity(id, context, start, end, userId, keyId, reason);
        row.method = "HARDWARE_TOKEN";
        return row;
    }

    public static LoginAttemptEntity webAuthn(UUID id, LoginContext context, Instant start, Instant end,
                                               Long userId, Long keyId, LoginReason reason) {
        var row = new LoginAttemptEntity(id, context, start, end, userId, keyId, reason);
        row.method = "WEBAUTHN";
        return row;
    }

    public LoginAttemptEntity(UUID id, LoginContext context, Instant startedAt, Instant createdAt,
                              Long userId, Long authenticatorId, LoginReason reason) {
        this.id = id.toString();
        this.createdAt = createdAt;
        this.startedAt = startedAt;
        this.userId = userId;
        this.authenticatorId = authenticatorId;
        this.clientId = context.oauthClientId();
        this.correlationId = context.correlationId().toString();
        this.sourceTag = context.sourceTag();
        this.reason = reason.name();
        this.outcome = reason.outcome();
    }
}
