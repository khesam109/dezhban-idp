package com.khesam.server.config;

import com.khesam.server.security.admin.*;
import com.khesam.server.security.authorization.TokenActivity;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.*;
import org.springframework.context.annotation.*;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.savedrequest.NullRequestCache;

import java.time.Clock;

@Configuration(proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@Profile(SupportIntrospector.PROFILE)
@ConditionalOnProperty(name = "dezhban.admin.client-id")
class SupportConfiguration {
    @Bean @Order(9)
    SecurityFilterChain supportApi(HttpSecurity http, TokenActivity activity, RegisteredClientRepository clients,
            Clock clock, @Value("${dezhban.authorization.issuer}") String issuer,
            @Value("${dezhban.admin.client-id}") String clientId) throws Exception {
        return endpoint(http, clock, issuer, "/admin/accounts/lookup", 128,
                new SupportIntrospector(activity, clients, clientId));
    }

    static SecurityFilterChain endpoint(HttpSecurity http, Clock clock, String issuer, String path, int bodyLimit,
                                        OpaqueTokenIntrospector introspector) throws Exception {
        AuthenticationEntryPoint challenge = (request, response, error) -> {
            response.setHeader("WWW-Authenticate", "Bearer");
            response.setStatus(401);
        };
        return http.securityMatcher(path)
                // A backend supplies an explicit bearer header. This chain rejects cookies and never saves a session.
                .sessionManagement(m -> m.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .requestCache(c -> c.requestCache(new NullRequestCache()))
                .csrf(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .addFilterBefore(new SupportAdmission(clock, issuer, path, bodyLimit), SecurityContextHolderFilter.class)
                .exceptionHandling(e -> e.authenticationEntryPoint(challenge))
                .oauth2ResourceServer(r -> r.authenticationEntryPoint(challenge)
                        .opaqueToken(o -> o.introspector(introspector)))
                .authorizeHttpRequests(r -> r.requestMatchers(HttpMethod.POST, path)
                        .authenticated().anyRequest().denyAll())
                .build();
    }
}
