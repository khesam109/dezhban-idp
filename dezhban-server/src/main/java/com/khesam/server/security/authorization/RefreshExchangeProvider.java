package com.khesam.server.security.authorization;

import com.khesam.authentication.api.HardwarePrincipal;
import com.khesam.authentication.api.HardwareTokens;
import com.khesam.clients.security.DezhbanRegisteredClients;
import com.khesam.clients.security.RenewalPilot;
import com.khesam.grants.api.GrantStore;
import com.khesam.grants.api.RefreshStore;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.authorization.*;
import org.springframework.security.oauth2.server.authorization.authentication.*;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.token.*;

import java.security.Principal;
import java.time.*;
import java.util.UUID;

import static java.time.temporal.ChronoUnit.SECONDS;

/** Spring validates the protocol. Only the Oracle winner may release a staged response. */
public final class RefreshExchangeProvider implements AuthenticationProvider {
    public static final String CEILING = "dezhban.refresh.ceiling";
    private final RefreshStore store;
    private final RefreshEligibility eligibility;
    private final HardwareTokens hardware;
    private final JwtGenerator signer;
    private final String kid;
    private final Clock clock;

    public RefreshExchangeProvider(RefreshStore store, RefreshEligibility eligibility, HardwareTokens hardware,
                                   JwtGenerator signer, String kid, Clock clock) {
        this.store = store;
        this.eligibility = eligibility;
        this.hardware = hardware;
        this.signer = signer;
        this.kid = kid;
        this.clock = clock;
    }

    @Override public boolean supports(Class<?> type) {
        return OAuth2RefreshTokenAuthenticationToken.class.equals(type);
    }

    private RegisteredClient backend(Authentication request) {
        if (!(request.getPrincipal() instanceof OAuth2ClientAuthenticationToken caller) || !caller.isAuthenticated()
                || !ClientAuthenticationMethod.CLIENT_SECRET_BASIC.equals(caller.getClientAuthenticationMethod()))
            throw invalid();
        var client = caller.getRegisteredClient();
        if (client == null || !Boolean.TRUE.equals(client.getClientSettings().getSetting(DezhbanRegisteredClients.RENEWING))
                || !client.getClientSettings().isRequireAuthorizationConsent() || client.getTokenSettings().isReuseRefreshTokens()
                || !client.getAuthorizationGrantTypes().contains(AuthorizationGrantType.REFRESH_TOKEN)) throw invalid();
        return client;
    }

    private RefreshStore.Owner owner(RegisteredClient client) {
        Long version = client.getClientSettings().getSetting(DezhbanRegisteredClients.REVISION);
        if (version == null) throw invalid();
        return new RefreshStore.Owner(UUID.fromString(client.getId()), version);
    }

    /** The code provider has checked client, PKCE, revision, replay and callback. */
    Authentication open(OAuth2AuthorizationCodeAuthenticationToken request, OAuth2Authorization source,
                        GrantStore.Grant grant) {
        var client = backend(request);
        var ceiling = grant.proof().authenticatedAt().plusSeconds(RenewalPilot.LIMITS.absoluteSeconds());
        return issue(request, owner(client), grant, source, ceiling);
    }

    @Override public Authentication authenticate(Authentication authentication) {
        var request = (OAuth2RefreshTokenAuthenticationToken) authentication;
        var client = backend(request);
        var owner = owner(client);
        var presented = store.find(owner, request.getRefreshToken()).orElseThrow(RefreshExchangeProvider::invalid);
        if (presented.spent()) {
            // A predecessor may have expired while its successor is still live. Commit the
            // locked replay decision before raising invalid_grant outside that transaction.
            store.rotate(owner, request.getRefreshToken(), null, null, eligibility);
            throw invalid();
        }
        var grant = presented.grant();
        if (grant.revision() != owner.revision() || !clock.instant().isBefore(presented.expiresAt())) throw invalid();
        if (!request.getScopes().isEmpty() && !request.getScopes().equals(grant.scopes()))
            throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_SCOPE);

        // A refresh retains the original grant and proof even after the code and browser session expire.
        var source = OAuth2Authorization.withRegisteredClient(client).id(grant.id().toString())
                .principalName(grant.proof().subject().toString()).authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizedScopes(grant.scopes()).attribute(Principal.class.getName(), CodeLookup.principal(grant.proof()))
                .attribute(CodeLookup.AUDIENCE, grant.audience())
                .refreshToken(new OAuth2RefreshToken(request.getRefreshToken(), presented.issuedAt(), presented.expiresAt()))
                .build();
        return issue(request, owner, grant, source, presented.absoluteExpiry());
    }

    private Authentication issue(Authentication request, RefreshStore.Owner owner, GrantStore.Grant grant,
                                 OAuth2Authorization source, Instant absolute) {
        var ceiling = absolute.truncatedTo(SECONDS);
        Authentication user = source.getAttribute(Principal.class.getName());
        // Check the proof before signing, while the clock still has sub-second precision.
        var checkedAt = clock.instant();
        if (checkedAt.isBefore(grant.proof().authenticatedAt()) || !checkedAt.isBefore(ceiling)
                || !eligibility.permits(grant)
                || !(user.getPrincipal() instanceof HardwarePrincipal proof)) throw invalid();

        // No network calls under Oracle locks. An unavailable validator propagates as a
        // temporary failure. The writer checks the returned deadline again after waiting.
        var trust = hardware.trustedUntil(proof).orElseThrow(RefreshExchangeProvider::invalid);
        var next = new RefreshStore.Successor(trust);
        var stage = new ProtocolAuthorization(OAuth2Authorization.from(source).attribute(CEILING, ceiling).build());
        OAuth2TokenGenerator<OAuth2Token> generator = context -> {
            if (!OAuth2TokenType.REFRESH_TOKEN.equals(context.getTokenType())) return signer.generate(context);
            // Stage the exact value whose digest will be inserted. Oracle owns the final
            // idle deadline. The OAuth response exposes only the opaque refresh value.
            var now = clock.instant();
            var idle = now.plusSeconds(RenewalPilot.LIMITS.idleSeconds());
            if (!now.isBefore(ceiling)) throw invalid();
            return new OAuth2RefreshToken(next.secret(), now, idle.isBefore(ceiling) ? idle : ceiling);
        };
        boolean opening = request instanceof OAuth2AuthorizationCodeAuthenticationToken;
        AuthenticationProvider provider = opening
                ? new OAuth2AuthorizationCodeAuthenticationProvider(stage, generator)
                : new OAuth2RefreshTokenAuthenticationProvider(stage, generator);
        var response = (OAuth2AccessTokenAuthenticationToken) provider.authenticate(request);
        var saved = stage.saved();
        var access = saved.getAccessToken();
        if ((opening && !saved.getToken(OAuth2AuthorizationCode.class).isInvalidated())
                || response.getRefreshToken() == null || !next.secret().equals(response.getRefreshToken().getTokenValue())
                || !next.secret().equals(saved.getRefreshToken().getToken().getTokenValue())
                || !response.getAccessToken().getTokenValue().equals(access.getToken().getTokenValue())
                || !grant.scopes().equals(access.getToken().getScopes())) throw invalid();
        var candidate = new GrantStore.Access(UUID.fromString((String) access.getClaims().get("jti")), kid,
                access.getToken().getIssuedAt().truncatedTo(SECONDS), access.getToken().getExpiresAt().truncatedTo(SECONDS));
        var committed = request instanceof OAuth2AuthorizationCodeAuthenticationToken code
                ? store.open(owner, grant, code.getCode(), candidate, next, eligibility)
                : store.rotate(owner, ((OAuth2RefreshTokenAuthenticationToken) request).getRefreshToken(), candidate, next, eligibility);
        if (committed.isEmpty()) throw invalid();
        return response;
    }

    private static OAuth2AuthenticationException invalid() {
        return new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT);
    }
}
