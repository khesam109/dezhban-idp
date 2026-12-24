package com.khesam.authentication.data.entity;

import jakarta.persistence.*;
import org.hibernate.annotations.Immutable;

import java.time.Instant;
import java.util.UUID;

@Entity
@Immutable
@Table(name = "DEVICE_BOUND_EVENT")
public class DeviceEvent {
    @Column(name = "USER_ID") private long owner;
    @Column(name = "AUTHENTICATOR_ID") private Long key;
    @Column(name = "CORRELATION_ID") private String correlation;
    @Column(name = "ACTOR_KIND") private String actor;
    @Column(name = "ACTOR_REF") private String reference;
    @Column(name = "EVENT_TYPE") private String type;
    @Column(name = "REASON_CODE") private String reason;
    @Column(name = "CLIENT_REGISTRATION_ID") private String client;
    @Column(name = "POLICY_VERSION") private String version;
    @Id @Column(name = "ID") private String id;
    @Column(name = "CREATED_AT") private Instant created;

    protected DeviceEvent() {}

    public DeviceEvent(UUID id, Instant now, long owner, Long key, UUID correlation, UUID actingOwner,
                       String type, String reason, UUID client, String version) {
        this.id = id.toString();
        created = now;
        this.owner = owner;
        this.key = key;
        this.correlation = correlation.toString();
        actor = actingOwner == null ? "SYSTEM" : "OWNER";
        reference = actingOwner == null ? null : actingOwner.toString();
        this.type = type;
        this.reason = reason;
        this.client = client == null ? null : client.toString();
        this.version = version;
    }
}
