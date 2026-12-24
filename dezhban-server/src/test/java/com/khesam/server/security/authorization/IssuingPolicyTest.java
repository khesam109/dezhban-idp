package com.khesam.server.security.authorization;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.OAuth2TokenFormat;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;

import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class IssuingPolicyTest {
    private static final String URI = "https://mobile.example/callback";

    private RegisteredClient client(String redirect, OAuth2TokenFormat format, int seconds) {
        return RegisteredClient.withId("test").clientId("mobile")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).redirectUri(redirect)
                .tokenSettings(TokenSettings.builder().accessTokenFormat(format)
                        .accessTokenTimeToLive(Duration.ofSeconds(seconds)).build()).build();
    }

    @Test void registrationMustFitTheSupportedTokenProfile() {
        assertThat(CodeIssuer.supported(client(URI, OAuth2TokenFormat.SELF_CONTAINED, 300), URI)).isTrue();
        assertThat(CodeIssuer.supported(client(URI, OAuth2TokenFormat.SELF_CONTAINED, 301), URI)).isFalse();
        assertThat(CodeIssuer.supported(client(URI, OAuth2TokenFormat.REFERENCE, 60), URI)).isFalse();
        assertThat(CodeIssuer.supported(client(URI, OAuth2TokenFormat.SELF_CONTAINED, 60), URI + "/")).isFalse();
    }

    @Test void existingCallbackQueryCannotPrepopulateOAuthResponse() {
        var safe = URI + "?target=account";
        assertThat(CodeIssuer.supported(client(safe, OAuth2TokenFormat.SELF_CONTAINED, 300), safe)).isTrue();
        for (String name : List.of("code", "state", "%73tate", "iss", "error")) {
            var conflict = safe + "&" + name + "=existing";
            assertThat(CodeIssuer.supported(client(conflict, OAuth2TokenFormat.SELF_CONTAINED, 300), conflict)).isFalse();
        }
    }
}
