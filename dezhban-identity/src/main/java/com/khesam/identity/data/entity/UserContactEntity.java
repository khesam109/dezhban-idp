package com.khesam.identity.data.entity;

import com.khesam.identity.api.ContactStatus;
import com.khesam.identity.api.ContactType;
import com.khesam.identity.api.ContactView;
import jakarta.persistence.*;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import org.hibernate.type.NumericBooleanConverter;

import java.time.Instant;

@Entity
@Table(name = "USER_CONTACT")
@EntityListeners(AuditingEntityListener.class)
public class UserContactEntity {

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "USER_ID", updatable = false)
    private EndUserEntity user;

    @Enumerated(EnumType.STRING)
    @Column(name = "CONTACT_TYPE", length = 30, nullable = false, updatable = false)
    private ContactType type;

    // Changing a phone number creates a new unverified row. Proof cannot move between values.
    @Column(name = "CONTACT_VALUE", length = 320, nullable = false, updatable = false)
    private String value;

    @Convert(converter = NumericBooleanConverter.class)
    @Column(name = "IS_PRIMARY", nullable = false)
    private boolean primaryContact;

    @Column(name = "VERIFIED_AT")
    private Instant verifiedAt;

    @Enumerated(EnumType.STRING)
    @Column(name = "STATUS", nullable = false, length = 20)
    private ContactStatus status = ContactStatus.ACTIVE;

    @Id
    @GeneratedValue(strategy = GenerationType.SEQUENCE, generator = "USER_CONTACT")
    @SequenceGenerator(name = "USER_CONTACT", sequenceName = "USER_CONTACT_SEQ", allocationSize = 50)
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

    protected UserContactEntity() {}

    public UserContactEntity(EndUserEntity user, ContactType type, String value) {
        this.user = user;
        this.type = type;
        this.value = value;
    }

    public void setPrimary(boolean primary) {
        this.primaryContact = primary;
    }

    public void disable() {
        primaryContact = false;
        verifiedAt = null;
        status = ContactStatus.DISABLED;
    }

    public void recordVerification(Instant time) {
        verifiedAt = time;
    }

    public ContactView view() {
        return new ContactView(id, type, value, primaryContact, verifiedAt, status, version);
    }
}
