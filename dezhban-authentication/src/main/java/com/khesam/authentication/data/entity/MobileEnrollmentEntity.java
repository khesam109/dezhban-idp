package com.khesam.authentication.data.entity;

import jakarta.persistence.*;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "MOBILE_ENROLLMENT")
public class MobileEnrollmentEntity {
    public enum Status { ISSUED, CLAIMED, COMPLETED, CANCELLED, EXPIRED }

    @Column(name = "MOFATESH_CORRELATION_ID", length = 128, nullable = false, updatable = false)
    private String correlation;
    @Column(name = "STARTED_AT", nullable = false, updatable = false)
    private Instant started;
    @Column(name = "EXPIRES_AT", nullable = false, updatable = false)
    private Instant expires;
    @Column(name = "STATUS", length = 16, nullable = false)
    @Enumerated(EnumType.STRING)
    private Status status;
    @Column(name = "TICKET_DIGEST", length = 32)
    private byte[] ticket;
    @Column(name = "TICKET_EXPIRES_AT", nullable = false, updatable = false)
    private Instant ticketExpires;
    @Column(name = "CODE_TAG", length = 32)
    private byte[] code;
    @Column(name = "FAILED_CODES", nullable = false, precision = 1)
    private int failures;
    @Column(name = "EVIDENCE_TAG", nullable = false, length = 32, updatable = false)
    private byte[] evidence;
    @Column(name = "KEY_ID", length = 64, nullable = false, updatable = false)
    private String keyId;
    @Column(name = "BINDING_DIGEST", length = 32)
    private byte[] binding;
    @Column(name = "CLAIMED_AT")
    private Instant claimedAt;
    @Column(name = "COMPLETED_AT")
    private Instant completedAt;
    @Column(name = "USER_ID")
    private Long userId;

    @Id @Column(name = "ID", length = 36)
    private String id;
    @Column(name = "CREATED_AT", nullable = false, updatable = false)
    private Instant created;
    @Column(name = "MODIFIED_AT")
    private Instant modified;
    @Version @Column(name = "VERSION", nullable = false)
    private int version;

    protected MobileEnrollmentEntity() {}

    public MobileEnrollmentEntity(UUID id, Instant now, String correlation, Instant started, Instant expires,
                                  Instant ticketExpires, byte[] ticket, byte[] code, byte[] evidence, String keyId) {
        this.id = id.toString();
        this.created = now;
        this.correlation = correlation;
        this.started = started;
        this.expires = expires;
        this.ticketExpires = ticketExpires;
        this.ticket = ticket;
        this.code = code;
        this.evidence = evidence;
        this.keyId = keyId;
        this.status = Status.ISSUED;
    }

    public boolean completed() { return status == Status.COMPLETED; }
    public void expireClaim(Instant now) { terminate(Status.EXPIRED, now); }
    public String id() { return id; }
    public String correlation() { return correlation; }
    public Instant expires() { return expires; }
    public String keyId() { return keyId; }
    public boolean matchesTicket(byte[] digest) {
        return status == Status.ISSUED && MessageDigest.isEqual(ticket, digest);
    }
    public boolean matchesCode(byte[] tag) { return MessageDigest.isEqual(code, tag); }
    public boolean matchesEvidence(byte[] tag) { return MessageDigest.isEqual(evidence, tag); }
    public boolean boundTo(byte[] digest) {
        return status == Status.CLAIMED && MessageDigest.isEqual(binding, digest);
    }

    public boolean expire(Instant now) {
        if (status == Status.ISSUED && !now.isBefore(ticketExpires)
                || status == Status.CLAIMED && !now.isBefore(expires)) {
            terminate(Status.EXPIRED, now);
            return true;
        }
        return false;
    }

    public boolean wrongCode(Instant now) {
        modified = now;
        if (++failures < 5) return false;
        cancel(now);
        return true;
    }

    public void claim(byte[] digest, Instant now) {
        status = Status.CLAIMED;
        binding = digest;
        ticket = code = null;
        claimedAt = modified = now;
    }

    public void complete(long account, Instant now) {
        userId = account;
        completedAt = now;
        terminate(Status.COMPLETED, now);
    }

    public void cancel(Instant now) { terminate(Status.CANCELLED, now); }

    private void terminate(Status terminal, Instant now) {
        status = terminal;
        ticket = code = binding = null;
        modified = now;
    }
}
