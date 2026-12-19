package com.khesam.authentication.data.entity;

import com.khesam.authentication.api.AuthenticatorMethod;
import com.khesam.authentication.domain.FailureWindow;
import jakarta.persistence.*;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import java.time.Instant;

@Entity
@Table(name = "LOGIN_GUARD")
@EntityListeners(AuditingEntityListener.class)
public class LoginGuardEntity {
    @Embeddable
    public record Key(@Column(name = "USER_ID") long userId,
                      @Column(name = "METHOD", length = 30) @Enumerated(EnumType.STRING) AuthenticatorMethod method) {}

    @Column(name = "FAILED_COUNT", nullable = false)
    private int count;

    @Column(name = "WINDOW_STARTED_AT")
    private Instant startedAt;

    @Column(name = "LOCKED_UNTIL")
    private Instant lockedUntil;

    @EmbeddedId
    private Key key;

    @CreatedDate
    @Column(name = "CREATED_AT", nullable = false, updatable = false)
    private Instant createdAt;

    @LastModifiedDate
    @Column(name = "MODIFIED_AT")
    private Instant modifiedAt;

    @Version
    @Column(name = "VERSION", nullable = false)
    private Long version;

    protected LoginGuardEntity() {}

    public LoginGuardEntity(Key key) {
        this.key = key;
    }

    public FailureWindow window() {
        return new FailureWindow(count, startedAt, lockedUntil);
    }

    public void apply(FailureWindow next) {
        count = next.count();
        startedAt = next.startedAt();
        lockedUntil = next.lockedUntil();
    }
}
