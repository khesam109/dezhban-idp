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
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import java.util.UUID;

import static com.khesam.identity.api.IdentityException.Reason.*;

@Service
@Transactional(readOnly = true)
class AccountService implements Accounts {

    private final UserRepository users;
    private final ProfileRepository profiles;
    private final ContactRepository contacts;
    private final Clock clock;

    AccountService(UserRepository users, ProfileRepository profiles, ContactRepository contacts, Clock clock) {
        this.users = users;
        this.profiles = profiles;
        this.contacts = contacts;
        this.clock = clock;
    }

    @Override
    @Transactional
    public AccountView provisionMobile(VerifiedMobileIdentity input) {
        if (input == null) throw new IdentityException(INVALID_IDENTITY);
        var username = IdentityPolicy.mobileUsername(input.nationalId());
        var details = IdentityPolicy.details(input.details(), LocalDate.now(clock));
        var mobile = IdentityPolicy.contact(ContactType.MOBILE, input.mobile());
        Instant now = clock.instant();
        var identityTime = IdentityPolicy.evidence(input.identityVerifiedAt(), now);
        var mobileTime = IdentityPolicy.evidence(input.mobileVerifiedAt(), now);

        // Join the caller's transaction so later credential enrollment can roll back
        // the entire account. Provisioning alone never enables a new account.
        try {
            var user = users.save(new EndUserEntity(username, AccountType.MOBILE_USER));
            profiles.save(new UserProfileEntity(user, input.nationalId(), details, identityTime));
            var contact = new UserContactEntity(user, ContactType.MOBILE, mobile);
            contact.setPrimary(true);
            contact.recordVerification(mobileTime);
            contacts.saveAndFlush(contact);
            return user.view();
        } catch (DataIntegrityViolationException failure) {
            // Oracle arbitrates concurrent attempts. Do not misclassify other integrity errors.
            throw IdentityWriteFailure.translate(failure);
        }
    }

    @Override
    public Optional<AccountView> findById(long id) {
        return users.findById(id).map(EndUserEntity::view);
    }

    @Override
    public Optional<AccountView> findBySubject(UUID subject) {
        return users.findBySubject(subject).map(EndUserEntity::view);
    }

    @Override
    public Optional<AccountView> findByUsername(String username) {
        return users.findByUsername(IdentityPolicy.username(username)).map(EndUserEntity::view);
    }

    @Override
    @Transactional(propagation = Propagation.MANDATORY)
    public AccountView lockForDecision(long id) {
        return users.findLockedById(id).orElseThrow(() -> new IdentityException(NOT_FOUND)).view();
    }

    @Override
    @Transactional
    public AccountView activate(long id, long expectedVersion) {
        // Serialize this check with primary-contact changes using the same parent lock.
        var user = users.findLockedById(id).orElseThrow(() -> new IdentityException(NOT_FOUND));
        IdentityPolicy.checkVersion(user.view().version(), expectedVersion);
        checkActivation(id, user);
        user.activate();
        users.flush();
        return user.view();
    }

    private void checkActivation(long id, EndUserEntity user) {
        var profile = profiles.findById(id).orElseThrow(() -> new IdentityException(INVALID_IDENTITY));
        var mobile = contacts.findByUserIdAndTypeAndPrimaryContactTrue(id, ContactType.MOBILE)
                .orElseThrow(() -> new IdentityException(PRIMARY_MOBILE_REQUIRED));
        if (user.view().type() == AccountType.MOBILE_USER) {
            var now = clock.instant();
            IdentityPolicy.evidence(profile.view().identityVerifiedAt(), now);
            IdentityPolicy.evidence(mobile.view().verifiedAt(), now);
        }
    }

    @Override
    @Transactional(propagation = Propagation.MANDATORY)
    public Optional<AccountView> lockMobile(UUID subject) {
        return users.findLockedBySubjectAndType(subject, AccountType.MOBILE_USER).map(EndUserEntity::view);
    }

    @Override
    @Transactional(propagation = Propagation.MANDATORY)
    public Optional<AccountView> restoreMobile(long id, long expectedVersion) {
        var user = current(id, expectedVersion);
        var account = user.view();
        if (account.type() != AccountType.MOBILE_USER || account.enabled() || account.notBefore() == null)
            return Optional.empty();
        try {
            checkActivation(id, user);
        } catch (IdentityException ineligible) {
            // Expected refusal must leave the outer transaction able to record the conflict.
            return Optional.empty();
        }
        // One dirty flush and version increment. Proof started during the hold must also expire.
        user.invalidateBefore(cutoff());
        user.activate();
        users.flush();
        return Optional.of(user.view());
    }

    @Override
    @Transactional
    public AccountView suspend(long id, long expectedVersion) {
        var user = current(id, expectedVersion);
        user.suspend(cutoff());
        users.flush();
        return user.view();
    }

    @Override
    @Transactional
    public AccountView invalidateEvidence(long id, long expectedVersion) {
        var user = current(id, expectedVersion);
        user.invalidateBefore(cutoff());
        users.flush();
        return user.view();
    }

    private EndUserEntity current(long id, long expectedVersion) {
        var user = users.findById(id).orElseThrow(() -> new IdentityException(NOT_FOUND));
        IdentityPolicy.checkVersion(user.view().version(), expectedVersion);
        return user;
    }

    private Instant cutoff() {
        // Store the first representable microsecond strictly after this operation.
        // A proof produced in the same Oracle timestamp tick must not survive.
        return clock.instant().truncatedTo(ChronoUnit.MICROS).plus(1, ChronoUnit.MICROS);
    }
}
