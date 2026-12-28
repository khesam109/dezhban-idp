package com.khesam.server.security.authorization;

import com.khesam.authentication.api.BrowserPrincipal;
import com.khesam.clients.api.ClientRegistry;
import com.khesam.clients.security.DezhbanRegisteredClients;
import com.khesam.grants.api.GrantStore;
import com.khesam.grants.api.ConsentStore;
import com.khesam.server.security.browser.AuthorizationFlow;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.authorization.*;
import org.springframework.security.oauth2.server.authorization.authentication.*;
import org.springframework.security.oauth2.server.authorization.client.*;
import org.springframework.security.oauth2.server.authorization.context.*;
import org.springframework.security.oauth2.server.authorization.settings.*;

import java.net.*;
import java.time.*;
import java.util.*;

import static java.nio.charset.StandardCharsets.UTF_8;

public final class CodeIssuer implements AuthorizationServerContext {
    private final AuthorizationServerSettings settings;
    private final RegisteredClientRepository clients;
    private final ClientRegistry registry;
    private final GrantStore store;
    private final ConsentStore consents;
    private final Clock clock;
    private final NativeFlowService nativeFlows;

    public CodeIssuer(AuthorizationServerSettings settings, RegisteredClientRepository clients,
                      ClientRegistry registry, GrantStore store, Clock clock, NativeFlowService nativeFlows,
                      ConsentStore consents) {
        this.consents = consents;
        this.nativeFlows = nativeFlows;
        this.settings = settings;
        this.clients = clients;
        this.registry = registry;
        this.store = store;
        this.clock = clock;
    }

    @Override public String getIssuer() { return settings.getIssuer(); }
    @Override public AuthorizationServerSettings getAuthorizationServerSettings() { return settings; }

    static boolean android(RegisteredClient client) {
        return client.getAuthorizationGrantTypes().contains(org.springframework.security.oauth2.core.AuthorizationGrantType.REFRESH_TOKEN)
                && "FIRST_PARTY_MOBILE".equals(client.getClientSettings().getSetting(DezhbanRegisteredClients.CATEGORY));
    }

    static boolean supported(RegisteredClient client, String redirect) {
        // During drain the registration stays visible to the authenticated revocation endpoint.
        if (client.getAuthorizationGrantTypes().contains(org.springframework.security.oauth2.core.AuthorizationGrantType.REFRESH_TOKEN)
                && !Boolean.TRUE.equals(client.getClientSettings().getSetting(DezhbanRegisteredClients.RENEWING))) return false;
        var tokens = client.getTokenSettings();
        if (!OAuth2TokenFormat.SELF_CONTAINED.equals(tokens.getAccessTokenFormat())
                || tokens.getAccessTokenTimeToLive().compareTo(Duration.ofMinutes(5)) > 0
                || redirect == null || !client.getRedirectUris().contains(redirect)) return false;
        // An existing query must not prepopulate the callback's response fields.
        var query = URI.create(redirect).getRawQuery();
        if (query == null) return true;
        for (String part : query.split("[&;]", -1)) {
            String name = URLDecoder.decode(part.split("=", 2)[0], UTF_8);
            if (Set.of("state", "code", "error", "iss").contains(name)) return false;
        }
        return true;
    }

    /** Called only after spending the browser continuation and checking live delegation. */
    public String issue(AuthorizationFlow flow, Authentication user) {
        return issue(flow, user, null, null);
    }

    String issue(AuthorizationFlow flow, Authentication user, ConsentStore.Approval approval,
                 ConsentStore.LocalCheck local) {
        var binding = Objects.requireNonNull(flow.binding());
        var proof = (BrowserPrincipal) user.getPrincipal();
        var stage = new ProtocolAuthorization(null);
        var provider = new OAuth2AuthorizationCodeRequestAuthenticationProvider(clients, stage,
                approval == null ? new InMemoryOAuth2AuthorizationConsentService()
                        : new ConsentProjection(approval));
        var defaults = new OAuth2AuthorizationCodeRequestAuthenticationValidator();
        provider.setAuthenticationValidator(context -> {
            defaults.accept(context);
            var client = context.getRegisteredClient();
            if ((android(client) && !flow.enrolling()) || !supported(client, flow.redirect()) || !flow.registration().toString().equals(client.getId())
                    || !Long.valueOf(flow.revision()).equals(client.getClientSettings().getSetting(DezhbanRegisteredClients.REVISION))
                    || !client.getClientSettings().isRequireProofKey()
                    || client.getClientSettings().isRequireAuthorizationConsent() != (approval != null)) {
                throw new IllegalStateException("Registration changed");
            }
        });
        var request = new OAuth2AuthorizationCodeRequestAuthenticationToken(getIssuer() + settings.getAuthorizationEndpoint(),
                flow.clientId(), user, flow.redirect(), binding.state(), flow.scopes(),
                Map.of("code_challenge_method", "S256", "code_challenge", binding.challenge()));
        // This continuation runs on the browser chain, outside SAS's endpoint context filter.
        var previous = AuthorizationServerContextHolder.getContext();
        OAuth2AuthorizationCodeRequestAuthenticationToken response;
        try {
            AuthorizationServerContextHolder.setContext(this);
            response = (OAuth2AuthorizationCodeRequestAuthenticationToken) provider.authenticate(request);
        } finally {
            if (previous == null) AuthorizationServerContextHolder.resetContext();
            else AuthorizationServerContextHolder.setContext(previous);
        }
        var saved = stage.saved();
        var code = Objects.requireNonNull(response.getAuthorizationCode());
        var policy = registry.active(flow.clientId()).filter(p -> flow.current(p, clock.instant())
                && p.acceptsEvidenceAt(proof.authenticatedAt())).orElseThrow();
        if (policy.consentRequired() != (approval != null) || (approval != null && flow.enrolling())
                || !proof.subject().toString().equals(saved.getPrincipalName())
                || !flow.redirect().equals(response.getRedirectUri()) || !flow.scopes().equals(saved.getAuthorizedScopes())
                || !binding.state().equals(response.getState()) || !saved.getRegisteredClientId().equals(policy.id().toString())) {
            throw new IllegalStateException("Unexpected authorization response");
        }
        var evidence = new GrantStore.Proof(proof.subject(), proof.userId(), proof.authenticatorId(), proof.method().name(),
                proof.attemptId(), proof.correlationId(), proof.authenticatedAt(), flow.reused());
        var grant = new GrantStore.Grant(UUID.fromString(saved.getId()), policy.id(), policy.clientId(), policy.version(),
                policy.audience(), evidence, saved.getAuthorizedScopes(), flow.redirect(), binding.challenge(),
                code.getIssuedAt(), code.getExpiresAt());
        if (flow.enrolling()) Objects.requireNonNull(nativeFlows).link(flow, grant, code.getTokenValue());
        else if (approval != null) consents.issue(approval, grant, code.getTokenValue(), local);
        else store.issue(grant, code.getTokenValue());
        // Preserve the registered URI byte for byte. Only encode the two new parameter values.
        return flow.redirect() + (flow.redirect().contains("?") ? "&" : "?")
                + "code=" + URLEncoder.encode(code.getTokenValue(), UTF_8)
                + "&state=" + URLEncoder.encode(binding.state(), UTF_8);
    }
}
