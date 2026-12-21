package com.khesam.authentication.domain;

import com.khesam.authentication.api.Mofatesh.*;
import com.khesam.authentication.data.entity.MobileEnrollmentEntity;
import com.khesam.identity.api.PersonalDetails;
import com.khesam.identity.api.VerifiedMobileIdentity;
import org.junit.jupiter.api.Test;

import java.time.*;
import java.util.*;

import static com.khesam.authentication.domain.EnrollmentPolicy.*;
import static org.assertj.core.api.Assertions.*;

class EnrollmentPolicyTest {
    private final Instant start = Instant.parse("2026-03-16T08:00:00Z");
    private final Instant cutoff = start.plusSeconds(1800);
    private final VerifiedMobileIdentity person = new VerifiedMobileIdentity("0123456789",
            new PersonalDetails("Example", "Mobile", LocalDate.of(1999, 1, 1)), "+12025550120", start, start);
    private final Evidence proof = new Evidence("attempt", "MOBILE_REGISTRATION", "VERIFIED", start,
            cutoff.plusSeconds(30), person);

    @Test void deadlineIsAnchoredToStartAndExclusive() {
        assertThat(deadline(proof)).isEqualTo(cutoff);
        assertThat(validate("attempt", proof, cutoff.minusNanos(1000))).isEqualTo(proof);
        assertThatThrownBy(() -> validate("attempt", proof, cutoff)).isInstanceOf(Rejected.class);
        var early = new Evidence("attempt", proof.purpose(), proof.status(), start, start.plusSeconds(15), person);
        assertThatThrownBy(() -> validate("attempt", early, start.plusSeconds(15))).isInstanceOf(Rejected.class);
    }

    @Test void rejectCrossAttemptCrossPurposeAndUnverifiedContact() {
        assertThatThrownBy(() -> validate("different", proof, start)).isInstanceOf(Rejected.class);
        var recovery = new Evidence("attempt", "RECOVERY", proof.status(), start, cutoff, person);
        assertThatThrownBy(() -> validate("attempt", recovery, start)).isInstanceOf(Rejected.class);
        var stale = new VerifiedMobileIdentity(person.nationalId(), person.details(), person.mobile(),
                start, start.minusSeconds(1));
        var invalid = new Evidence("attempt", proof.purpose(), proof.status(), start, cutoff, stale);
        assertThatThrownBy(() -> validate("attempt", invalid, start)).isInstanceOf(Rejected.class);
    }

    @Test void independentTicketAndClaimDeadlines() {
        var row = row();
        assertThat(row.expire(start.plusSeconds(300))).isTrue();
        assertThat(row.matchesTicket(digest("ticket"))).isFalse();
        var claimed = row();
        claimed.claim(digest("binding"), start.plusSeconds(299));
        assertThat(claimed.expire(start.plusSeconds(300))).isFalse();
        assertThat(claimed.boundTo(digest("another"))).isFalse();
        assertThat(claimed.expire(cutoff)).isTrue();
        assertThat(claimed.boundTo(digest("binding"))).isFalse();
        assertThat(claimed.expire(cutoff)).isFalse();
    }

    private MobileEnrollmentEntity row() {
        return new MobileEnrollmentEntity(UUID.randomUUID(), start, "attempt", start, cutoff,
                start.plusSeconds(300), digest("ticket"), new byte[32], new byte[32], "test");
    }

    @Test void tagsAreBoundToOneGrantAndKeyRotationKeepsExistingEvidenceVerifiable() {
        String old = Base64.getEncoder().encodeToString(new byte[32]);
        String current = Base64.getEncoder().encodeToString(digest("new"));
        String blocked = "a local compromised password";
        var list = Set.of(HexFormat.of().formatHex(digest(blocked)));
        var initial = new EnrollmentPolicy("old", Map.of("old", old), list);
        var next = new EnrollmentPolicy("next", Map.of("old", old, "next", current), list);
        assertThat(next.evidenceTag("old", proof)).isEqualTo(initial.evidenceTag("old", proof));
        assertThat(next.evidenceTag("next", proof)).isNotEqualTo(initial.evidenceTag("old", proof));
        assertThat(next.codeTag("next", "A", "00000001")).isNotEqualTo(next.codeTag("next", "B", "00000001"));
        assertThat(next.strong(blocked)).isFalse();
        assertThat(next.strong("short")).isFalse();
        assertThat(next.strong("a".repeat(15))).isFalse();
        assertThat(next.strong("a synthetic passphrase")).isTrue();
    }
}
