package com.khesam.clients.domain;

import com.khesam.access.api.AccountChanges.Actor;
import com.khesam.clients.api.ClientCategory;
import com.khesam.clients.api.ClientReviews.*;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.*;

import static org.assertj.core.api.Assertions.*;

class ReviewPolicyTest {
    private final Boundary boundary = new Boundary("manager", Set.of("pilot", "reader"));
    private final UUID id = UUID.randomUUID();
    private final Instant now = Instant.parse("2026-01-01T00:00:00.123456Z");
    private final Actor actor = new Actor(UUID.randomUUID(), now, UUID.randomUUID(), "manager",
            1, UUID.randomUUID(), UUID.randomUUID());

    private Profile mobile(Set<String> callbacks, Set<String> scopes) {
        return new Profile("Mobile", ClientCategory.FIRST_PARTY_MOBILE, "urn:test:api", "none",
                true, 90, 300, "self-contained", callbacks, scopes);
    }

    private Command create(Profile p) {
        return new Command(id, null, "client", 0, Action.CREATE, p, null);
    }

    private ReviewRequest request(Set<String> uris, Map<String,Long> scopes) {
        return new ReviewRequest(id, now, now.plusSeconds(86400), actor, actor.grant(),
                create(mobile(uris, scopes.keySet())), scopes);
    }

    @Test void digestBindsTheExactReviewedSetAndCatalogRevisions() {
        var a = "https://app.example.org/a";
        var b = "https://app.example.org/b";
        var first = request(new LinkedHashSet<>(List.of(a,b)), Map.of("r", 1L, "s", 2L));
        var second = request(new LinkedHashSet<>(List.of(b,a)), Map.of("s", 2L, "r", 1L));
        assertThat(first.digest()).hasSize(64).isEqualTo(second.digest())
                .isNotEqualTo(request(Set.of(a,b), Map.of("r", 2L, "s", 1L)).digest())
                .isNotEqualTo(request(Set.of(a), first.versions()).digest());
    }

    @Test void protectManagementPilotPartnerAndResourceServerIdentities() {
        var mobile = mobile(Set.of("https://app.example.org/cb"), Set.of("read"));
        var grants = Set.of("authorization_code");
        for (String id : List.of("manager", "pilot", "reader", "rs-api"))
            assertThatThrownBy(() -> ReviewPolicy.allowed(boundary, id, mobile, grants)).isInstanceOf(Protected.class);
        var partner = new Profile("Partner", ClientCategory.THIRD_PARTY_MOBILE, mobile.audience(), "none",
                true, 90, 300, "self-contained", mobile.redirects(), mobile.scopes());
        assertThatThrownBy(() -> ReviewPolicy.validate(boundary, create(partner), null, now)).isInstanceOf(Protected.class);
        assertThatThrownBy(() -> ReviewPolicy.allowed(boundary, "ordinary", mobile, Set.of("authorization_code", "refresh_token")))
                .isInstanceOf(Protected.class);
        assertThatThrownBy(() -> ReviewPolicy.validate(boundary,
                create(mobile(mobile.redirects(), Set.of("dezhban.roles.manage"))), null, now)).isInstanceOf(Protected.class);
    }

    @Test void rejectImplicitReactivationAndUnchangedReplacement() {
        var p = mobile(Set.of("https://app.example.org/cb"), Set.of("read"));
        for (String status : List.of("ACTIVE", "DISABLED", "RETIRED")) {
            var current = new Snapshot(id, "mobile", "7", status, p, Set.of(), null, null);
            var edit = new Command(UUID.randomUUID(), id, "mobile", 7, Action.REPLACE, p, null);
            assertThatThrownBy(() -> ReviewPolicy.validate(boundary, edit, current, now)).isInstanceOf(Conflict.class);
        }
    }

    @Test void rejectWildcardAndCallbackWithoutHttps() {
        for (String url : List.of("https://app.example.org/*", "http://app.example.org/cb", "https://localhost/cb"))
            assertThatIllegalArgumentException().isThrownBy(() ->
                    ReviewPolicy.validate(boundary, create(mobile(Set.of(url), Set.of("read"))), null, now));
    }
}
