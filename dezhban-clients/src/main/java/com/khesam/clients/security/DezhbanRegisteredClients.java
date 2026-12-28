package com.khesam.clients.security;

import com.khesam.clients.data.OracleClientRegistry;
import com.khesam.clients.domain.Registration;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.OAuth2TokenFormat;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.Optional;

/** Protocol view only. Dezhban's account, audience and scope rules still apply before issuance. */
@Component
public final class DezhbanRegisteredClients implements RegisteredClientRepository {
    // Carry only nonsecret provenance from the same statement snapshot as SAS callbacks and scopes.
    public static final String REVISION = "dezhban.registration.version";
    public static final String CATEGORY = "dezhban.registration.category";

    public static final String RENEWING = "dezhban.registration.renewing";
    private final Optional<AndroidPilot> android;
    private final Optional<RenewalPilot> pilot;
    private final OracleClientRegistry registry;

    public DezhbanRegisteredClients(OracleClientRegistry registry, Optional<RenewalPilot> pilot, Optional<AndroidPilot> android) {
        this.android = android;
        this.pilot = pilot;
        this.registry = registry;
    }

    private boolean exposed(Registration row) {
        if (android.filter(p -> p.clientId().equals(row.clientId())).isPresent())
            return android.get().admits(row);
        return row.refresh() == null || pilot.filter(p -> p.admits(row)).isPresent();
    }

    @Override public RegisteredClient findById(String id) {
        return registry.byId(id).filter(this::exposed).map(this::map).orElse(null);
    }

    @Override public RegisteredClient findByClientId(String clientId) {
        return registry.byClientId(clientId).filter(this::exposed).map(this::map).orElse(null);
    }

    @Override public void save(RegisteredClient client) {
        // Provisioning and secret rotation require a trusted offline writer with a revision check.
        throw new UnsupportedOperationException("The web registry is read-only");
    }

    private RegisteredClient map(Registration row) {
        boolean machine = row.mode().equals("MACHINE");
        var tokens = TokenSettings.builder()
                .accessTokenTimeToLive(Duration.ofSeconds(row.tokenSeconds()))
                .accessTokenFormat(row.format().equals("reference")
                        ? OAuth2TokenFormat.REFERENCE : OAuth2TokenFormat.SELF_CONTAINED);
        if (!machine) tokens.authorizationCodeTimeToLive(Duration.ofSeconds(row.codeSeconds()));
        if (row.refresh() != null) {
            tokens.reuseRefreshTokens(false).refreshTokenTimeToLive(Duration.ofSeconds(row.refresh().idleSeconds()));
        }
        var client = RegisteredClient.withId(row.id().toString())
                .clientId(row.clientId()).clientName(row.name()).clientIdIssuedAt(row.createdAt())
                .authorizationGrantTypes(types -> row.grants().forEach(g -> types.add(new AuthorizationGrantType(g))))
                .redirectUris(values -> values.addAll(row.redirects()))
                .scopes(values -> values.addAll(row.scopes()))
                .clientSettings(ClientSettings.builder().requireProofKey(!machine)
                        .setting(RENEWING, row.refresh() != null && (row.method().equals("none")
                                ? android.orElseThrow().issuing() : pilot.orElseThrow().issuing()))
                        .setting(REVISION, row.version()).setting(CATEGORY, row.category().name())
                        .requireAuthorizationConsent(Boolean.TRUE.equals(row.consent())).build())
                .tokenSettings(tokens.build());
        // SAS defaults an omitted method to client_secret_basic, even for an installed app.
        if (row.method().equals("none")) {
            client.clientAuthenticationMethod(ClientAuthenticationMethod.NONE);
        } else {
            client.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                    .clientSecret(row.verifier()).clientSecretExpiresAt(row.expiresAt());
        }
        return client.build();
    }
}
