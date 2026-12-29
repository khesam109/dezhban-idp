package com.khesam.identity.application;

import com.khesam.identity.api.*;
import com.khesam.identity.data.entity.*;
import com.khesam.identity.data.repository.*;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.*;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.*;

class AccountRestorationTest {
    private static final Instant NOW = Instant.parse("2026-02-01T10:00:00.123456789Z");
    private final EndUserEntity user = new EndUserEntity("test", AccountType.MOBILE_USER);
    private final UserRepository users = mock(UserRepository.class);
    private final ProfileRepository profiles = mock(ProfileRepository.class);
    private final ContactRepository contacts = mock(ContactRepository.class);
    private final AccountService service = new AccountService(users, profiles, contacts, Clock.fixed(NOW, ZoneOffset.UTC));

    private void held(Instant cutoff, Instant verified) {
        // Supply the generated identity and version normally populated by Hibernate.
        ReflectionTestUtils.setField(user, "id", 1L);
        ReflectionTestUtils.setField(user, "version", 4L);
        user.suspend(cutoff);
        when(users.findById(1L)).thenReturn(Optional.of(user));
        var profile = mock(UserProfileEntity.class);
        when(profile.view()).thenReturn(new ProfileView(1, "0000000000", null, verified, 1));
        when(profiles.findById(1L)).thenReturn(Optional.of(profile));
        var contact = mock(UserContactEntity.class);
        when(contact.view()).thenReturn(new ContactView(2, ContactType.MOBILE, "+12025550120", true,
                NOW.minusSeconds(60), ContactStatus.ACTIVE, 1));
        when(contacts.findByUserIdAndTypeAndPrimaryContactTrue(1, ContactType.MOBILE)).thenReturn(Optional.of(contact));
    }

    @Test void restoringRejectsProofFromTheSameOracleTick() {
        held(NOW.minusSeconds(60), NOW.minusSeconds(120));
        var restored = service.restoreMobile(1, 4).orElseThrow();
        assertThat(restored.notBefore()).isEqualTo(Instant.parse("2026-02-01T10:00:00.123457Z"));
        assertThat(restored.acceptsEvidenceAt(NOW)).isFalse();
        assertThat(restored.acceptsEvidenceAt(restored.notBefore())).isTrue();
        verify(users).flush();
    }

    @Test void backwardClockAdjustmentCannotReopenEarlierEvidence() {
        var later = Instant.parse("2026-02-01T10:00:05Z");
        held(later, NOW.minusSeconds(120));
        assertThat(service.restoreMobile(1, 4).orElseThrow().notBefore()).isEqualTo(later);
    }

    @Test void missingIdentityEvidenceLeavesTheAccountDisabled() {
        held(NOW.minusSeconds(60), null);
        assertThat(service.restoreMobile(1, 4)).isEmpty();
        assertThat(user.view().enabled()).isFalse();
        verify(users, never()).flush();
    }
}
