package com.khesam.authentication.data.entity;

import com.khesam.authentication.api.MobilePrincipal;
import jakarta.persistence.*;
import org.hibernate.annotations.Immutable;

import java.time.Instant;
import java.util.UUID;

@Entity
@Immutable
@Table(name = "WEBAUTHN_REGISTRATION_EVENT")
public class WebAuthnEvent {
    @Column(name = "USER_ID") private long userId;
    @Column(name = "AUTHENTICATOR_ID") private Long authenticatorId;
    @Column(name = "CORRELATION_ID") private String correlation;
    @Column(name = "POLICY_VERSION") private String policy;
    @Column(name = "REASON_CODE") private String reason;

    @Id private String id;
    @Column(name = "CREATED_AT") private Instant created;

    protected WebAuthnEvent() {}

    public WebAuthnEvent(MobilePrincipal owner, Long authenticatorId, String policy, String reason, Instant time) {
        id = UUID.randomUUID().toString();
        created = time;
        userId = owner.userId();
        correlation = owner.correlationId().toString();
        this.authenticatorId = authenticatorId;
        this.policy = policy;
        this.reason = reason;
    }
}
