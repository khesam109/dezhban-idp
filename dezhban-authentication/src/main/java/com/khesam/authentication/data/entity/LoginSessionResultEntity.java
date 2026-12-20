package com.khesam.authentication.data.entity;

import com.khesam.authentication.api.SessionResults.Reason;
import jakarta.persistence.*;
import org.hibernate.annotations.Immutable;

import java.time.Instant;
import java.util.UUID;

@Entity
@Immutable
@Table(name = "LOGIN_SESSION_RESULT")
public class LoginSessionResultEntity {
    @Column(name = "OUTCOME", length = 12, nullable = false)
    private String outcome;

    @Enumerated(EnumType.STRING)
    @Column(name = "REASON_CODE", length = 32, nullable = false)
    private Reason reason;

    @Id
    @Column(name = "ATTEMPT_ID", length = 36)
    private String attemptId;

    @Column(name = "CREATED_AT", nullable = false)
    private Instant createdAt;

    protected LoginSessionResultEntity() {}

    public LoginSessionResultEntity(UUID attemptId, Instant createdAt, Reason reason) {
        this.outcome = reason == Reason.CONTEXT_SAVED ? "SAVED" : "FAILED";
        this.reason = reason;
        this.attemptId = attemptId.toString();
        this.createdAt = createdAt;
    }
}
