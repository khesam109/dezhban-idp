package com.khesam.server.config;

import com.khesam.authentication.api.HardwareTokens;
import com.khesam.clients.api.ClientRegistry;
import com.khesam.server.security.authorization.*;
import com.khesam.server.security.browser.*;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.*;
import org.springframework.core.annotation.Order;
import org.springframework.core.env.Environment;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.oauth2.server.authorization.*;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.savedrequest.NullRequestCache;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;

import java.time.Clock;

@Configuration(proxyBeanMethods = false)
@Profile("(authorization-lab | authorization-code) & !migrate & !hardware-provision")
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
class AuthorizationServerConfiguration {
    @Bean
    AuthorizationServerSettings issuerSettings(Environment environment,
            @Value("${dezhban.authorization.issuer}") String issuer) {
        if (environment.matchesProfiles("authorization-lab & authorization-code")) {
            throw new IllegalStateException("Select exactly one authorization profile");
        }
        return AuthorizationServerSettings.builder().issuer(AuthorizationRequestPolicy.issuer(issuer).toString()).build();
    }

    @Bean
    DelegationDecision delegation(ClientRegistry clients, BrowserAccess access, Clock clock) {
        return new DelegationDecision(clients, access, clock);
    }

    // Prevent implicit in-memory issuance even if the chain is accidentally widened later.
    @Bean
    OAuth2AuthorizationService noGrants() {
        return new OAuth2AuthorizationService() {
            @Override public void save(OAuth2Authorization authorization) { throw new UnsupportedOperationException(); }
            @Override public void remove(OAuth2Authorization authorization) { throw new UnsupportedOperationException(); }
            @Override public OAuth2Authorization findById(String id) { return null; }
            @Override public OAuth2Authorization findByToken(String token, OAuth2TokenType type) { return null; }
        };
    }

    @Bean
    OAuth2TokenGenerator<?> noTokens() { return context -> { throw new UnsupportedOperationException(); }; }

    @Bean
    @Order(5)
    SecurityFilterChain authorizationRequests(HttpSecurity http, AuthorizationServerSettings settings,
            RegisteredClientRepository clients, LoginFlowStore flows, BrowserPolicy policy, Clock clock,
            BrowserSecurityContextRepository contexts, ObjectProvider<HardwareTokens> hardware,
            OAuth2AuthorizationService grants, OAuth2TokenGenerator<?> generator, ObjectProvider<CodeIssuer> issuer,
            ObjectProvider<NativeFlowService> nativeFlows, ObjectProvider<ConsentService> consent) throws Exception {
        var admission = new AuthorizationRequestPolicy(AuthorizationRequestPolicy.issuer(settings.getIssuer()),
                policy, clock, hardware.getIfAvailable() != null, issuer.getIfAvailable() != null, nativeFlows.getIfAvailable(),
                consent.getIfAvailable() != null);
        // Keep the outer matcher narrower than SAS's aggregate endpoints matcher.
        return http.securityMatcher(PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.GET, "/oauth2/authorize"))
                .oauth2AuthorizationServer(server -> server.authorizationServerSettings(settings)
                        .registeredClientRepository(clients).authorizationService(grants).tokenGenerator(generator)
                        .authorizationEndpoint(endpoint -> endpoint
                                .authorizationCodeRequestAuthenticationValidator(admission::validate)
                                .errorResponseHandler((request, response, error) -> response.setStatus(400))))
                .securityContext(c -> c.requireExplicitSave(true).securityContextRepository(contexts))
                .requestCache(c -> c.requestCache(new NullRequestCache()))
                .logout(AbstractHttpConfigurer::disable)
                .addFilterBefore(admission, SecurityContextHolderFilter.class)
                .addFilterBefore(new AuthorizationInteractionFilter(flows), AuthorizationFilter.class)
                .exceptionHandling(errors -> errors.authenticationEntryPoint((req, res, ex) -> res.setStatus(403)))
                .authorizeHttpRequests(rules -> rules.anyRequest().denyAll())
                .build();
    }
}
