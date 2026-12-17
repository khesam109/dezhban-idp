package com.khesam.identity.api;

import java.time.Instant;
import java.util.List;

public interface Profiles {
    ProfileView get(long userId);

    /** Trusted identity correction. Mobile users require renewed verification. */
    ProfileView correct(long userId, long expectedVersion, PersonalDetails details, Instant verifiedAt);

    List<ContactView> contacts(long userId);
    ContactView addContact(long userId, ContactType type, String value);
    ContactView makePrimary(long userId, long contactId, long expectedVersion);
    ContactView disableContact(long userId, long contactId, long expectedVersion);

    /** Record evidence for this immutable contact only after an external check. */
    ContactView recordVerification(long userId, long contactId, long expectedVersion, Instant verifiedAt);
}
