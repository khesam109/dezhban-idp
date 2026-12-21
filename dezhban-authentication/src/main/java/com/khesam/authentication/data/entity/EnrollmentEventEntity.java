package com.khesam.authentication.data.entity;

import jakarta.persistence.*;
import org.hibernate.annotations.Immutable;
import java.time.Instant;
import java.util.UUID;

@Entity
@Immutable
@Table(name = "ENROLLMENT_EVENT")
public class EnrollmentEventEntity {
    public enum Reason {
        VERIFIED("ISSUE"), CODE_CONFIRMED("CLAIM"), WRONG_CODE("REJECT"), BUDGET_EXHAUSTED("CANCEL"),
        EVIDENCE_REJECTED("CANCEL"), IDENTITY_CONFLICT("CANCEL"), DEADLINE("EXPIRE"), ACCOUNT_CREATED("COMPLETE");

        private final String event;
        Reason(String event) { this.event = event; }
    }

    @Column(name = "ENROLLMENT_ID", nullable = false, length = 36)
    private String enrollmentId;
    @Column(name = "EVENT_TYPE", nullable = false, length = 24)
    private String event;
    @Column(name = "REASON_CODE", nullable = false, length = 32)
    @Enumerated(EnumType.STRING)
    private Reason reason;

    @Id @Column(name = "ID", length = 36)
    private String id;
    @Column(name = "CREATED_AT", nullable = false)
    private Instant created;

    protected EnrollmentEventEntity() {}

    public EnrollmentEventEntity(String enrollmentId, Reason reason, Instant time) {
        this.enrollmentId = enrollmentId;
        this.reason = reason;
        this.event = reason.event;
        this.id = UUID.randomUUID().toString();
        this.created = time;
    }
}
