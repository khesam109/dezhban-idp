package com.khesam.server.security.authorization;

import com.khesam.clients.security.AndroidPilot;
import com.khesam.dpop.ProofVerifier;
import com.khesam.dpop.ProofVerifier.Proof;
import com.khesam.grants.api.*;
import jakarta.servlet.http.*;
import org.springframework.security.authentication.*;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.authorization.authentication.*;
import org.springframework.security.oauth2.server.authorization.client.*;
import org.springframework.security.oauth2.server.authorization.token.JwtGenerator;
import org.springframework.security.web.authentication.AuthenticationConverter;

import java.time.*;
import java.util.*;

/** Public-client proof admission. SAS still authenticates the code via S256 and the native grant via installation. */
public final class AndroidExchange implements AuthenticationConverter {
    public static final String JKT = "dezhban.dpop.jkt";
    // Only the synchronous token chain sees this verified proof. Never put it in a session or authorization.
    static final ScopedValue<Proof> REQUEST = ScopedValue.newInstance();
    private final AndroidPilot pilot;
    private final ProofVerifier verifier;
    private final RegisteredClientRepository clients;
    private final DpopStore store;
    private final NativeFlowService flows;
    private final JwtGenerator generator;
    private final String kid;

    public AndroidExchange(AndroidPilot pilot, Clock clock, RegisteredClientRepository clients, DpopStore store,
                           NativeFlowService flows, JwtGenerator generator, String kid) {
        this.pilot = pilot;
        this.verifier = new ProofVerifier(clock);
        this.clients = clients;
        this.store = store;
        this.flows = flows;
        this.generator = generator;
        this.kid = kid;
    }

    boolean named(HttpServletRequest request) {
        return pilot.clientId().equals(request.getParameter("client_id"));
    }

    Proof verify(HttpServletRequest request, String endpoint, boolean withdrawal) {
        if (!named(request) || (!withdrawal && !pilot.issuing()) || request.getHeader("Cookie") != null
                || request.getHeader("Authorization") != null || request.getHeader("Transfer-Encoding") != null)
            throw new IllegalArgumentException();
        return verifier.verify(Collections.list(request.getHeaders("DPoP")), "POST", endpoint, null);
    }

    String challenge() { return verifier.challenge(); }

    // Always compare the trusted key before reserving replay state or touching a one-use credential.
    Instant claim(UUID registration, GrantStore.Binding binding) {
        if (!REQUEST.isBound() || binding == null || !flows.currentPolicy(registration, binding))
            throw invalid();
        return reserve(REQUEST.get(), binding);
    }

    private Instant reserve(Proof proof, GrantStore.Binding binding) {
        var time = Instant.ofEpochSecond(proof.issued());
        if (!binding.jkt().equals(proof.jkt()) || !store.claim(proof.jkt(), proof.digest(), time)) throw invalid();
        return time;
    }

    private static final class Pending extends AbstractAuthenticationToken {
        private final String secret;
        Pending(String secret) { super(List.of()); this.secret = secret; }
        @Override public Object getCredentials() { return null; }
        @Override public Object getPrincipal() { return "android"; }
    }

    private static final class Bound extends OAuth2ClientAuthenticationToken {
        private final DpopStore.Presentation presentation;
        private final Instant time;
        Bound(RegisteredClient client, DpopStore.Presentation presentation, Instant time) {
            super(client, ClientAuthenticationMethod.NONE, null);
            this.presentation = presentation;
            this.time = time;
        }
    }

    @Override public Authentication convert(HttpServletRequest request) {
        return REQUEST.isBound() && "refresh_token".equals(request.getParameter("grant_type"))
                ? new Pending(request.getParameter("refresh_token")) : null;
    }

    // Keep this provider local to the two SAS stages. Exporting it as a bean would
    // change Spring's discovery of the global password AuthenticationProvider.
    public AuthenticationProvider provider() {
        return new AuthenticationProvider() {
            @Override public boolean supports(Class<?> type) {
                return type == Pending.class || type == OAuth2RefreshTokenAuthenticationToken.class;
            }
            @Override public Authentication authenticate(Authentication request) {
                return exchange(request);
            }
        };
    }

    private RegisteredClient registration() {
        var client = clients.findByClientId(pilot.clientId());
        if (client == null || !CodeIssuer.android(client)) throw invalid();
        return client;
    }

    private RefreshStore.Owner owner(RegisteredClient client) {
        return new RefreshStore.Owner(UUID.fromString(client.getId()), pilot.revision());
    }

    private Authentication exchange(Authentication authentication) {
        if (authentication instanceof Pending pending) {
            var client = registration();
            var owner = owner(client);
            var row = store.mobile(owner, pending.secret).orElseThrow(AndroidExchange::invalid);
            return new Bound(client, row, claim(owner.registration(), row.grant().binding()));
        }
        var request = (OAuth2RefreshTokenAuthenticationToken) authentication;
        if (!(request.getPrincipal() instanceof Bound caller)) return null; // Basic Sokan provider
        var row = caller.presentation;
        var grant = row.grant();
        if (!caller.isAuthenticated() || !flows.trusted(grant)) throw invalid();
        if (row.spent()) {
            store.renew(row, request.getRefreshToken(), caller.time, null, null, () -> flows.permitted(grant));
            throw invalid();
        }
        if (!request.getScopes().isEmpty() && !request.getScopes().equals(grant.scopes()))
            throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_SCOPE);
        var next = new RefreshStore.Successor(grant.deadline());
        var candidate = NativeGrantAuthenticationProvider.sign(generator, kid, request, caller, grant.grant(),
                grant.proof().subject(), grant.audience(), grant.scopes(), grant.binding(), grant.deadline(), next);
        store.renew(row, request.getRefreshToken(), caller.time, candidate.metadata(), next, () -> flows.permitted(grant))
                .orElseThrow(AndroidExchange::invalid);
        return candidate.response();
    }

    void withdraw(String secret, Proof proof) {
        // RFC 7009 deliberately hides unknown and already withdrawn credentials.
        store.mobile(owner(registration()), secret).ifPresent(row -> {
            if (row.grant().binding().jkt().equals(proof.jkt()))
                store.withdraw(row, secret, reserve(proof, row.grant().binding()));
        });
    }

    private static OAuth2AuthenticationException invalid() {
        return new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT);
    }
}
