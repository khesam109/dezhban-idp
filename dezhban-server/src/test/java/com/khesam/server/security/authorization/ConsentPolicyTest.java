package com.khesam.server.security.authorization;

import com.khesam.clients.api.*;
import com.khesam.grants.api.ConsentStore.*;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.*;

import static com.khesam.clients.api.ClientCategory.*;
import static org.assertj.core.api.Assertions.*;

class ConsentPolicyTest {
    private final UUID registration = UUID.randomUUID();
    private final String read = "accounts.read", other = "transactions.read", write = "transfers.write";
    private final ConsentPolicy policy = new ConsentPolicy(Set.of(read, other, write));
    private final ClientPolicy mobile = client(FIRST_PARTY_MOBILE);
    private final Terms both = policy.terms(mobile, Set.of(read, other));

    private ClientPolicy client(ClientCategory category) {
        return client(category, null);
    }

    private ClientPolicy client(ClientCategory category, ClientPolicy.RefreshPolicy limits) {
        return new ClientPolicy(registration, "app", category, "api", null, 2, Set.of(), Set.of(read, other, write),
                false, true, "App", Map.of(read, new ClientPolicy.Scope(1, "Read balance"),
                        other, new ClientPolicy.Scope(1, "Read history"), write, new ClientPolicy.Scope(1, "Transfer")), limits);
    }

    @Test void renewalNoticeFixesBothLimitsAndCannotBeRemembered() {
        var scope = Set.of(read);
        var limits = new ClientPolicy.RefreshPolicy(900, 3600);
        var panel = client(SOKAN, limits);
        assertThat(policy.terms(panel, scope).notice()).isEqualTo("renewal-v1");
        assertThat(policy.remember(panel, scope)).isFalse();
        assertThat(policy.terms(client(SOKAN), scope).notice()).isEqualTo("delegation-v1");
        assertThatThrownBy(() -> policy.terms(client(FIRST_PARTY_MOBILE, limits), scope)).isInstanceOf(Stale.class);
        assertThatThrownBy(() -> policy.terms(client(SOKAN, new ClientPolicy.RefreshPolicy(600, 3600)), scope))
                .isInstanceOf(Stale.class);
        assertThatThrownBy(() -> policy.terms(client(SOKAN, new ClientPolicy.RefreshPolicy(900, 1800)), scope))
                .isInstanceOf(Stale.class);
    }

    private Snapshot last(boolean reusable) {
        return new Snapshot(1, UUID.randomUUID(), Outcome.APPROVED, both, Set.of(read),
                Instant.now().plusSeconds(10), reusable, true);
    }

    @Test void noImplicitReadClassificationOrMixedAndPanelReuse() {
        assertThat(new ConsentPolicy(Set.of()).remember(mobile, Set.of(read))).isFalse();
        assertThat(policy.remember(mobile, Set.of(write, read))).isFalse();
        assertThat(policy.remember(client(SOKAN), Set.of(read))).isFalse();
        assertThat(policy.remember(client(THIRD_PARTY_MOBILE), Set.of(read))).isFalse();
        assertThatThrownBy(() -> policy.terms(client(APPLICATION_PROVIDER), Set.of(read))).isInstanceOf(Stale.class);
    }

    @Test void reuseRequiresOneCurrentDecisionCoveringTheEntireNewRequest() {
        var current = policy.terms(mobile, Set.of(read));
        assertThat(policy.reusable(mobile, last(true), current)).isTrue();
        assertThat(policy.reusable(mobile, last(false), current)).isFalse();
        assertThat(policy.reusable(mobile, last(true), both)).isFalse();
        assertThat(policy.reusable(mobile, last(true), policy.terms(mobile, Set.of(other)))).isFalse();
        for (var drift : List.of(
                new Terms(3, "App", "api", ConsentPolicy.NOTICE, current.requested()),
                new Terms(2, "App", "new", ConsentPolicy.NOTICE, current.requested()),
                new Terms(2, "App", "api", "new", current.requested()),
                new Terms(2, "App", "api", ConsentPolicy.NOTICE, Map.of(read, new Scope(2, "Read balance"))),
                new Terms(2, "App", "api", ConsentPolicy.NOTICE, Map.of(read, new Scope(1, "New meaning")))))
            assertThat(policy.reusable(mobile, last(true), drift)).isFalse();
    }

    @Test void sasOnlySeesTheSelectedSubsetForOneSubjectAndRegistration() {
        var pair = new Pair(UUID.randomUUID(), registration);
        var request = new Request(pair, UUID.randomUUID(), 0, both, Instant.now().plusSeconds(60));
        var adapter = new ConsentProjection(new Approval(request, Set.of(read), false, null));
        var subject = pair.subject().toString();
        var value = adapter.findById(registration.toString(), subject);
        assertThat(value.getScopes()).containsExactly(read);
        assertThatThrownBy(() -> adapter.findById("app", subject)).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> adapter.findById(registration.toString(), "other")).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> adapter.save(value)).isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> adapter.remove(value)).isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> new Approval(request, Set.of(write), false, null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new Approval(request, Set.of(read), false, UUID.randomUUID()))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
