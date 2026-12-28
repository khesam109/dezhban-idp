package com.khesam.server.security.authorization;

import com.khesam.clients.api.ClientCategory;
import com.khesam.clients.security.DezhbanRegisteredClients;
import com.khesam.grants.api.GrantStore;
import com.khesam.server.security.browser.AuthorizationFlow;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.authentication.*;
import org.springframework.security.oauth2.server.authorization.token.JwtGenerator;

import java.security.Principal;
import java.util.UUID;

import static java.time.temporal.ChronoUnit.SECONDS;

/** Authorization Code provider for browser grants only. */
public final class CodeExchangeProvider implements AuthenticationProvider {
    private final GrantStore store;
    private final CodeLookup lookup;
    private final DelegationDecision decision;
    private final JwtGenerator generator;
    private final String keyId;
    private final RefreshExchangeProvider renewal;
    private final AndroidExchange android;

    public CodeExchangeProvider(GrantStore store, CodeLookup lookup, DelegationDecision decision,
                                JwtGenerator generator, String keyId, RefreshExchangeProvider renewal, AndroidExchange android) {
        this.android = android;
        this.renewal = renewal;
        this.store = store;
        this.lookup = lookup;
        this.decision = decision;
        this.generator = generator;
        this.keyId = keyId;
    }

    @Override public boolean supports(Class<?> type) {
        return OAuth2AuthorizationCodeAuthenticationToken.class.equals(type);
    }

    @Override public Authentication authenticate(Authentication authentication) {
        var request = (OAuth2AuthorizationCodeAuthenticationToken) authentication;
        if (!(request.getPrincipal() instanceof OAuth2ClientAuthenticationToken caller)
                || !caller.isAuthenticated() || caller.getRegisteredClient() == null) throw invalid();
        var client = caller.getRegisteredClient();
        var row = store.find(request.getCode()).orElseThrow(CodeExchangeProvider::invalid);
        var grant = row.grant();
        var settings = client.getClientSettings();
        // Both admitted client providers have already verified S256 for this exact code.
        // Never allow an unrelated client or a bad callback to trigger replay revocation.
        if (!grant.registration().toString().equals(client.getId()) || !grant.client().equals(client.getClientId())
                || !grant.redirect().equals(request.getRedirectUri()) || !settings.isRequireProofKey()
                || !client.getClientAuthenticationMethods().contains(caller.getClientAuthenticationMethod())
                || !CodeIssuer.supported(client, grant.redirect())) throw invalid();
        boolean bound = CodeIssuer.android(client);
        if (bound != (row.binding() != null) || bound != AndroidExchange.REQUEST.isBound()
                || !Long.valueOf(grant.revision()).equals(settings.getSetting(DezhbanRegisteredClients.REVISION))) throw invalid();
        var proof = bound ? new GrantStore.Possession(row.binding().jkt(),
                android.claim(grant.registration(), row.binding())) : null;
        if (row.consumed()) {
            store.replay(grant.id(), request.getCode(), proof);
            throw invalid();
        }
        var source = lookup.restore(client, request.getCode(), row);
        if (!bound && client.getAuthorizationGrantTypes().contains(AuthorizationGrantType.REFRESH_TOKEN)) {
            if (renewal == null) throw invalid();
            return renewal.open(request, source, grant);
        }
        var flow = new AuthorizationFlow(grant.registration(), grant.client(), grant.revision(),
                ClientCategory.valueOf(settings.getSetting(DezhbanRegisteredClients.CATEGORY)),
                grant.redirect(), grant.scopes(), grant.issued(), grant.expires());
        Authentication user = source.getAttribute(Principal.class.getName());
        if (!decision.permits(flow, user, grant.audience())) throw invalid();

        // No database lock during live certificate checks or signing. Spring's save is staged
        // locally so the generated response cannot escape until the conditional commit wins.
        var stage = new ProtocolAuthorization(source);
        var provider = new OAuth2AuthorizationCodeAuthenticationProvider(stage, generator);
        var response = (OAuth2AccessTokenAuthenticationToken) provider.authenticate(request);
        var saved = stage.saved();
        var access = saved.getAccessToken();
        if (!saved.getToken(OAuth2AuthorizationCode.class).isInvalidated() || response.getRefreshToken() != null
                || !access.getToken().getScopes().equals(grant.scopes()) || !decision.current(flow)) throw invalid();
        // JWT NumericDates are encoded in whole seconds. Store exactly what the verifier sees.
        var candidate = new GrantStore.Access(UUID.fromString((String) access.getClaims().get("jti")), keyId,
                access.getToken().getIssuedAt().truncatedTo(SECONDS), access.getToken().getExpiresAt().truncatedTo(SECONDS));
        if (!store.redeem(grant.id(), request.getCode(), candidate, proof)) throw invalid();
        if (bound) {
            var jwt = response.getAccessToken();
            return new OAuth2AccessTokenAuthenticationToken(client, caller, new OAuth2AccessToken(
                    OAuth2AccessToken.TokenType.DPOP, jwt.getTokenValue(), jwt.getIssuedAt(), jwt.getExpiresAt(), jwt.getScopes()));
        }
        return response;
    }

    private static OAuth2AuthenticationException invalid() {
        return new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT));
    }
}
