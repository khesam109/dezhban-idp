package com.khesam.server.config;

import com.khesam.access.api.AccessPolicy;
import com.khesam.authentication.api.*;
import com.khesam.clients.api.*;
import com.khesam.clients.security.AndroidPilot;
import com.khesam.grants.api.TokenLifecycle;
import com.khesam.grants.api.RefreshStore;
import com.khesam.identity.api.Accounts;
import com.khesam.server.security.authorization.*;
import com.khesam.server.operations.SecurityMetrics;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.*;
import org.springframework.context.annotation.*;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.authentication.ClientSecretAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.web.authentication.ClientSecretBasicAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.savedrequest.NullRequestCache;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;

import java.time.Clock;
import java.util.Map;

@Configuration(proxyBeanMethods = false)
@Profile("token-lifecycle & authorization-code & !authorization-lab & !migrate & !hardware-provision")
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
class LifecycleConfiguration {
    @Bean
    @Profile("native-oauth")
    @ConditionalOnProperty(name = "dezhban.android.client-id")
    AndroidPilot androidPilot(@Value("${dezhban.android.client-id}") String id,
                              @Value("${dezhban.android.revision}") long revision,
                              @Value("${dezhban.android.api-id}") String api,
                              @Value("${dezhban.android.issuing:false}") boolean issuing) {
        return new AndroidPilot(id, revision, api, issuing);
    }

    @Bean AccessTokenVerifier accessTokenVerifier(AuthorizationServerSettings settings, Clock clock,
            IssuingConfiguration.SigningMaterial material, TokenLifecycle tokens) {
        return new AccessTokenVerifier(settings.getIssuer(), clock, material.verificationKeys(), tokens);
    }

    @Bean TokenActivity tokenActivity(AccessTokenVerifier verifier, TokenLifecycle tokens, ClientRegistry clients,
            Accounts accounts, Authenticators factors, AccessPolicy permissions, ObjectProvider<HardwareTokens> hardware,
            ObjectProvider<WebAuthn> webAuthn, ObjectProvider<InstallationVerifier> installations,
            DeviceBound devices, Clock clock) {
        return new TokenActivity(verifier, tokens, clients, accounts, factors, permissions, hardware,
                webAuthn, installations, devices, clock);
    }

    @Bean @Order(7)
    SecurityFilterChain introspection(HttpSecurity http, AuthorizationServerSettings settings, Clock clock,
            Introspectors callers, TokenActivity activity, ObjectProvider<AndroidPilot> pilot,
            com.khesam.grants.api.DpopStore proofs, ObjectProvider<SecurityMetrics> metrics,
            @Value("${dezhban.lifecycle.source-per-minute:6000}") int sourceLimit,
            @Value("${dezhban.lifecycle.caller-per-minute:6000}") int callerLimit) throws Exception {
        var path = settings.getTokenIntrospectionEndpoint();
        var admission = new LifecycleAdmissionFilter(AuthorizationRequestPolicy.issuer(settings.getIssuer()), path,
                clock, sourceLimit, callerLimit);
        var recorder = metrics.getIfAvailable();
        var provider = new IntrospectionProvider(activity, callers, settings.getIssuer(), pilot.getIfAvailable(), proofs,
                recorder == null ? ignored -> {} : recorder::decision);
        return endpoint(http, path, admission)
                .oauth2AuthorizationServer(server -> server.authorizationServerSettings(settings)
                        .clientAuthentication(c -> c.authenticationConverters(list -> {
                            list.clear();
                            list.add(new ClientSecretBasicAuthenticationConverter());
                        }).authenticationProviders(list -> {
                            list.clear();
                            list.add(provider.callerAuthentication(admission));
                        }).errorResponseHandler(LifecycleAdmissionFilter::failure))
                        .tokenIntrospectionEndpoint(e -> e.authenticationProviders(list -> {
                            list.clear();
                            list.add(provider);
                        }).errorResponseHandler(LifecycleAdmissionFilter::failure)))
                .build();
    }

    @Bean @Order(8)
    @ConditionalOnProperty(name = "dezhban.lifecycle.client-revocation", havingValue = "true")
    SecurityFilterChain clientRevocation(HttpSecurity http, AuthorizationServerSettings settings, Clock clock,
            RegisteredClientRepository clients, OAuth2AuthorizationService grants, AccessTokenVerifier verifier,
            TokenLifecycle tokens, RefreshStore refresh, ObjectProvider<AndroidExchange> mobile,
            @Value("${dezhban.lifecycle.revocations-per-minute:60}") int limit) throws Exception {
        var path = settings.getTokenRevocationEndpoint();
        var admission = new LifecycleAdmissionFilter(AuthorizationRequestPolicy.issuer(settings.getIssuer()), path,
                clock, limit, limit, mobile.getIfAvailable());
        var basic = new ClientSecretAuthenticationProvider(clients, grants);
        basic.setPasswordEncoder(new DelegatingPasswordEncoder("bcrypt", Map.of("bcrypt", new BCryptPasswordEncoder(12))));
        return endpoint(http, path, admission)
                .oauth2AuthorizationServer(server -> server.authorizationServerSettings(settings)
                        .clientAuthentication(c -> c.authenticationConverters(list -> {
                            list.clear();
                            list.add(new ClientSecretBasicAuthenticationConverter());
                        }).authenticationProviders(list -> {
                            list.clear();
                            list.add(basic);
                        }).errorResponseHandler(LifecycleAdmissionFilter::failure))
                        .tokenRevocationEndpoint(e -> e.authenticationProviders(list -> {
                            list.clear();
                            list.add(new ClientRevocationProvider(verifier, tokens, refresh, admission));
                        }).errorResponseHandler(LifecycleAdmissionFilter::failure)))
                .build();
    }

    private static HttpSecurity endpoint(HttpSecurity http, String path, LifecycleAdmissionFilter admission) throws Exception {
        // Only this one POST may reach this chain's SAS filters. Neither chain can issue a token.
        return http.securityMatcher(PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, path))
                .sessionManagement(m -> m.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .requestCache(c -> c.requestCache(new NullRequestCache()))
                .logout(AbstractHttpConfigurer::disable)
                .addFilterBefore(admission, SecurityContextHolderFilter.class)
                .authorizeHttpRequests(r -> r.anyRequest().authenticated());
    }
}
