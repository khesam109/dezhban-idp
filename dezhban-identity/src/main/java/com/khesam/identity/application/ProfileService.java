package com.khesam.identity.application;

import com.khesam.identity.api.*;
import com.khesam.identity.data.entity.EndUserEntity;
import com.khesam.identity.data.entity.UserContactEntity;
import com.khesam.identity.data.entity.UserProfileEntity;
import com.khesam.identity.data.repository.ContactRepository;
import com.khesam.identity.data.repository.ProfileRepository;
import com.khesam.identity.data.repository.UserRepository;
import com.khesam.identity.domain.IdentityPolicy;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;

import static com.khesam.identity.api.IdentityException.Reason.*;

@Service
@Transactional(readOnly = true)
class ProfileService implements Profiles {

    private final ProfileRepository profiles;
    private final UserRepository users;
    private final ContactRepository contacts;
    private final Clock clock;

    ProfileService(ProfileRepository profiles, UserRepository users, ContactRepository contacts, Clock clock) {
        this.profiles = profiles;
        this.users = users;
        this.contacts = contacts;
        this.clock = clock;
    }

    @Override
    public ProfileView get(long userId) {
        return profile(userId).view();
    }

    @Override
    @Transactional
    public ProfileView correct(long userId, long expectedVersion, PersonalDetails details, Instant verifiedAt) {
        var account = users.findById(userId).orElseThrow(() -> new IdentityException(NOT_FOUND));
        var profile = profile(userId);
        var existing = profile.view();
        IdentityPolicy.checkVersion(existing.version(), expectedVersion);
        if (account.view().type() == AccountType.MOBILE_USER || verifiedAt != null) {
            verifiedAt = IdentityPolicy.evidence(verifiedAt, clock.instant());
            if (existing.identityVerifiedAt() != null && !verifiedAt.isAfter(existing.identityVerifiedAt())) {
                throw new IdentityException(MISSING_VERIFICATION);
            }
        }
        profile.correct(IdentityPolicy.details(details, LocalDate.now(clock)), verifiedAt);
        profiles.flush();
        return profile.view();
    }

    @Override
    public List<ContactView> contacts(long userId) {
        return contacts.findByUserIdOrderById(userId).stream().map(UserContactEntity::view).toList();
    }

    @Override
    @Transactional
    public ContactView addContact(long userId, ContactType type, String value) {
        var user = users.findById(userId).orElseThrow(() -> new IdentityException(NOT_FOUND));
        var contact = new UserContactEntity(user, type, IdentityPolicy.contact(type, value));
        try {
            return contacts.saveAndFlush(contact).view();
        } catch (DataIntegrityViolationException failure) {
            throw IdentityWriteFailure.translate(failure);
        }
    }

    @Override
    @Transactional
    public ContactView makePrimary(long userId, long contactId, long expectedVersion) {
        var user = lockAccount(userId);
        var candidate = currentContact(userId, contactId, expectedVersion);
        var next = candidate.view();
        if (user.view().type() == AccountType.MOBILE_USER && next.type() == ContactType.MOBILE) {
            IdentityPolicy.evidence(next.verifiedAt(), clock.instant());
        }
        if (next.primary()) return next;

        // The unique index is immediate. Flush the old primary before promoting
        // the replacement, keeping both changes inside one transaction.
        contacts.findByUserIdAndTypeAndPrimaryContactTrue(userId, next.type()).ifPresent(previous -> {
            previous.setPrimary(false);
            contacts.flush();
        });
        candidate.setPrimary(true);
        contacts.flush();
        return candidate.view();
    }

    @Override
    @Transactional
    public ContactView disableContact(long userId, long contactId, long expectedVersion) {
        var user = lockAccount(userId);
        var contact = currentContact(userId, contactId, expectedVersion);
        if (user.view().enabled() && contact.view().primary() && contact.view().type() == ContactType.MOBILE) {
            throw new IdentityException(PRIMARY_MOBILE_REQUIRED);
        }
        contact.disable();
        contacts.flush();
        return contact.view();
    }

    @Override
    @Transactional
    public ContactView recordVerification(long userId, long contactId, long expectedVersion, Instant verifiedAt) {
        var contact = currentContact(userId, contactId, expectedVersion);
        contact.recordVerification(IdentityPolicy.evidence(verifiedAt, clock.instant()));
        contacts.flush();
        return contact.view();
    }

    private UserProfileEntity profile(long userId) {
        return profiles.findById(userId).orElseThrow(() -> new IdentityException(NOT_FOUND));
    }

    private EndUserEntity lockAccount(long userId) {
        return users.findLockedById(userId).orElseThrow(() -> new IdentityException(NOT_FOUND));
    }

    private UserContactEntity currentContact(long userId, long contactId, long expectedVersion) {
        var contact = contacts.findByIdAndUserId(contactId, userId)
                .orElseThrow(() -> new IdentityException(NOT_FOUND));
        IdentityPolicy.checkVersion(contact.view().version(), expectedVersion);
        if (contact.view().status() != ContactStatus.ACTIVE) throw new IdentityException(INVALID_CONTACT);
        return contact;
    }
}
