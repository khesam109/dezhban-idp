package com.khesam.server.security.authorization;

import com.khesam.access.api.AccessPolicy;
import com.khesam.authentication.api.BrowserPrincipal;
import com.khesam.clients.api.*;
import com.khesam.grants.api.ConsentStore;
import com.khesam.grants.api.ConsentStore.*;
import com.khesam.server.security.browser.AuthorizationFlow;
import com.khesam.server.security.browser.LoginFlowStore.Prompt;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Profile;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;

import java.net.URLEncoder;
import java.time.Clock;
import java.util.*;
import static java.nio.charset.StandardCharsets.UTF_8;

@Service
@Profile(ConsentService.PROFILE)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public final class ConsentService {
    public static final String PROFILE = "authorization-consent & authorization-code & token-lifecycle & !authorization-lab & !migrate & !hardware-provision";
    private final ConsentStore store;
    private final ClientRegistry registry;
    private final AccessPolicy access;
    private final DelegationDecision delegation;
    private final ConsentPolicy policy;
    private final CodeIssuer issuer;
    private final Clock clock;

    public ConsentService(ConsentStore store, ClientRegistry registry, AccessPolicy access, DelegationDecision delegation,
                          CodeIssuer issuer, Clock clock, @Value("${dezhban.consent.remember-scopes:}") Set<String> reviewed) {
        this.store = store;
        this.registry = registry;
        this.access = access;
        this.delegation = delegation;
        this.issuer = issuer;
        this.clock = clock;
        this.policy = new ConsentPolicy(reviewed);
    }

    public record Start(Prompt prompt, String location) {
        @Override public String toString() { return "Start[redacted]"; }
    }

    private ClientPolicy current(AuthorizationFlow flow) {
        return registry.active(flow.clientId()).filter(p -> flow.current(p, clock.instant())).orElseThrow(Stale::new);
    }

    /** The result controller already checked live delegation for the full original request. */
    public Start begin(AuthorizationFlow flow, Authentication auth) {
        var client = current(flow);
        if (!client.consentRequired()) return new Start(null, issuer.issue(flow, auth));
        if (flow.enrolling()) throw new Stale();
        var proof = (BrowserPrincipal) auth.getPrincipal();
        var pair = new Pair(proof.subject(), client.id());
        var terms = policy.terms(client, flow.scopes());
        var last = store.latest(pair).orElse(null);
        var request = new Request(pair, proof.attemptId(), last == null ? 0 : last.version(), terms, flow.expires());
        if (policy.reusable(client, last, terms)) {
            var approval = new Approval(request, flow.scopes(), false, last.id());
            return new Start(null, issuer.issue(flow, auth, approval, local(flow, request, proof)));
        }
        return new Start(new Prompt(UUID.randomUUID().toString(), flow, request, policy.remember(client, flow.scopes())), null);
    }

    public String decide(Prompt prompt, Authentication auth, boolean allow, Set<String> selected, boolean remember) {
        var flow = prompt.flow();
        var request = prompt.request();
        var proof = (BrowserPrincipal) auth.getPrincipal();
        if (!proof.attemptId().equals(request.attempt()) || !proof.subject().equals(request.pair().subject())
                || !delegation.permits(flow, auth, request.terms().audience())) throw new Stale();
        var check = local(flow, request, proof);
        if (!allow) {
            store.deny(request, check);
            return flow.redirect() + (flow.redirect().contains("?") ? "&" : "?")
                    + "error=access_denied&state=" + URLEncoder.encode(flow.binding().state(), UTF_8);
        }
        if (remember && (!prompt.remember() || !policy.remember(current(flow), flow.scopes()))) throw new Stale();
        var approval = new Approval(request, selected, remember, null);
        return issuer.issue(flow.narrow(selected), auth, approval, check);
    }

    private LocalCheck local(AuthorizationFlow flow, Request request, BrowserPrincipal proof) {
        // Only local reads under the pair lock. The potentially remote factor check ran before this transaction.
        return () -> {
            var client = current(flow);
            return client.acceptsEvidenceAt(proof.authenticatedAt())
                    && policy.terms(client, flow.scopes()).equals(request.terms())
                    && access.evaluate(proof.userId(), proof.subject(), proof.authenticatedAt())
                        .eligibleScopes().containsAll(flow.scopes());
        };
    }

    public record Connection(Relationship row, String clientId, Set<String> remembered) {
        public Connection { remembered = Set.copyOf(remembered); }
    }

    public List<Connection> connections(BrowserPrincipal proof) {
        return store.relationships(proof.subject()).stream().map(row -> {
            var identity = registry.identify(row.pair().registration()).orElseThrow(Stale::new);
            var last = row.latest();
            var active = registry.active(identity.clientId()).filter(c -> c.id().equals(identity.id()));
            Set<String> remembered = new TreeSet<>();
            active.ifPresent(client -> {
                for (String scope : last.selected()) {
                    if (client.scopes().contains(scope) && policy.remember(client, Set.of(scope))
                            && last.covers(policy.terms(client, Set.of(scope)))) remembered.add(scope);
                }
            });
            return new Connection(row, identity.clientId(), remembered);
        }).toList();
    }

    public void disconnect(Pair pair, BrowserPrincipal proof, long version) {
        if (!pair.subject().equals(proof.subject())) throw new Stale();
        store.disconnect(pair, proof.attemptId(), version, "disconnect-v1");
    }
}
