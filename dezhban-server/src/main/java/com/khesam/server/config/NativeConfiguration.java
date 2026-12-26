package com.khesam.server.config;

import com.khesam.access.api.AccessPolicy;
import com.khesam.authentication.api.DeviceBound;
import com.khesam.authentication.security.devicebound.DeviceProfile;
import com.khesam.clients.api.ClientRegistry;
import com.khesam.grants.api.NativeFlowStore;
import com.khesam.server.security.authorization.*;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.*;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.savedrequest.NullRequestCache;
import org.springframework.transaction.PlatformTransactionManager;

import java.time.Clock;
import java.util.List;

@Configuration(proxyBeanMethods = false)
@Profile("native-oauth & authorization-code & !authorization-lab & !migrate & !hardware-provision")
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
class NativeConfiguration {
    @Bean NativeFlowService nativeFlows(AuthorizationServerSettings settings, ClientRegistry registry,
            RegisteredClientRepository clients, NativeFlowStore store, DeviceBound devices, AccessPolicy access,
            ObjectProvider<InstallationVerifier> verifier, List<DeviceProfile> profiles, Clock clock,
            PlatformTransactionManager transactions) {
        return new NativeFlowService(settings, registry, clients, store, devices, access, verifier.getIfAvailable(),
                profiles, clock, transactions);
    }

    // No ambient session credentials. Keep this CSRF exemption confined to the native endpoints.
    @Bean @Order(6)
    SecurityFilterChain nativeEndpoints(HttpSecurity http) throws Exception {
        return http.securityMatcher("/native/**")
                .sessionManagement(m -> m.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .requestCache(c -> c.requestCache(new NullRequestCache()))
                .csrf(AbstractHttpConfigurer::disable).logout(AbstractHttpConfigurer::disable)
                .authorizeHttpRequests(r -> r.requestMatchers(HttpMethod.POST, "/native/prepare",
                        "/native/attest", "/native/challenge", "/native/confirm").permitAll().anyRequest().denyAll())
                .build();
    }
}
