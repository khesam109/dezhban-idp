package com.khesam.identity.data.entity;

import com.khesam.identity.api.AccountType;
import com.khesam.identity.api.PersonalDetails;
import com.khesam.identity.api.ProfileView;
import jakarta.persistence.*;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import java.time.Instant;
import java.time.LocalDate;

@Entity
@Table(name = "USER_PROFILE")
@EntityListeners(AuditingEntityListener.class)
public class UserProfileEntity {

    // Navigate only from profile to account. Login queries never need the private profile.
    @MapsId
    @OneToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "USER_ID", updatable = false)
    private EndUserEntity user;

    // The composite FK prevents misclassifying the owner to evade the national-ID key.
    @Enumerated(EnumType.STRING)
    @Column(name = "USER_TYPE", length = 30, nullable = false, updatable = false)
    private AccountType type;

    @Column(name = "NATIONAL_ID", length = 10, nullable = false, updatable = false)
    private String nationalId;

    @Column(name = "FIRST_NAME", length = 100, nullable = false)
    private String firstName;

    @Column(name = "LAST_NAME", length = 150, nullable = false)
    private String lastName;

    @Column(name = "BIRTH_DATE", nullable = false)
    private LocalDate birthDate;

    @Column(name = "IDENTITY_VERIFIED_AT")
    private Instant verifiedAt;

    @Id
    @Column(name = "USER_ID")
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

    protected UserProfileEntity() {}

    public UserProfileEntity(EndUserEntity user, String nationalId, PersonalDetails details, Instant verifiedAt) {
        this.user = user;
        this.type = user.view().type();
        this.nationalId = nationalId;
        correct(details, verifiedAt);
    }

    public void correct(PersonalDetails details, Instant verifiedAt) {
        firstName = details.firstName();
        lastName = details.lastName();
        birthDate = details.birthDate();
        this.verifiedAt = verifiedAt;
    }

    public ProfileView view() {
        return new ProfileView(id, nationalId, new PersonalDetails(firstName, lastName, birthDate),
                verifiedAt, version);
    }
}
