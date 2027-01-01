package com.khesam.server.config;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.beans.factory.config.BeanFactoryPostProcessor;
import org.springframework.core.env.Environment;
import org.springframework.context.annotation.*;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.savedrequest.NullRequestCache;

import java.security.cert.X509Certificate;
import java.util.Set;

@Configuration(proxyBeanMethods = false)
class ManagementSecurityConfiguration {
    private static final Set<String> ROUTES = Set.of("/actuator/health/liveness",
            "/actuator/health/readiness", "/actuator/prometheus");

    @Bean
    static BeanFactoryPostProcessor preventUnprotectedListener(Environment env) {
        return factory -> {
            if (!env.matchesProfiles("operations") && env.getProperty("management.server.port", Integer.class, -1) != -1)
                throw new IllegalStateException("Management listener requires operations profile");
        };
    }

    @Bean @Order(-100) @Profile("operations")
    SecurityFilterChain managementSecurity(HttpSecurity http, @Value("${management.server.port}") int port) throws Exception {
        // Boot's child management context delegates to the parent security chain.
        // Match the entire connector so /login and SAS paths can never fall through.
        return http.securityMatcher(request -> request.getLocalPort() == port)
                .sessionManagement(m -> m.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .requestCache(c -> c.requestCache(new NullRequestCache()))
                .csrf(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .authorizeHttpRequests(rules -> rules.requestMatchers(ManagementSecurityConfiguration::agentRead)
                        .permitAll().anyRequest().denyAll())
                .exceptionHandling(errors -> errors.authenticationEntryPoint((req, res, ex) -> res.setStatus(403))
                        .accessDeniedHandler((req, res, ex) -> res.setStatus(403)))
                .build();
    }

    private static boolean agentRead(HttpServletRequest request) {
        // Tomcat has already verified the chain against the dedicated mTLS trust store.
        return request.isSecure() && request.getDispatcherType() == DispatcherType.REQUEST
                && request.getAttribute("jakarta.servlet.request.X509Certificate") instanceof X509Certificate[] chain
                && chain.length > 0 && "GET".equals(request.getMethod()) && ROUTES.contains(request.getRequestURI())
                && request.getQueryString() == null && request.getHeader("Cookie") == null
                && request.getHeader("Authorization") == null;
    }
}
