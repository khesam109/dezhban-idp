package com.khesam.server.config;

import com.khesam.clients.api.ClientReviews;
import com.khesam.server.application.ClientAdministration;
import com.khesam.server.security.admin.*;
import com.khesam.server.security.authorization.TokenActivity;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.*;
import org.springframework.context.annotation.*;
import org.springframework.core.annotation.Order;
import org.springframework.core.env.Environment;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.transaction.PlatformTransactionManager;

import java.time.Clock;
import java.util.*;
import java.util.stream.Collectors;

@Configuration(proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@Profile(SupportIntrospector.PROFILE)
@ConditionalOnProperty(name = "dezhban.admin.management-client-id")
@EnableMethodSecurity
class ClientAdministrationConfiguration {
    @Bean @Order(1)
    SecurityFilterChain managementApi(HttpSecurity http, TokenActivity activity, RegisteredClientRepository clients,
            Clock clock, @Value("${dezhban.authorization.issuer}") String issuer,
            @Value("${dezhban.admin.management-client-id}") String manager) throws Exception {
        return SupportConfiguration.endpoint(http, clock, issuer, "/admin/clients", 32768,
                new ControlIntrospector(activity, clients, manager, ClientReviews.SCOPE));
    }

    @Bean
    ClientAdministration clientAdministration(ClientReviews reviews, TokenActivity activity,
            PlatformTransactionManager transactions, Environment env) {
        var excluded = List.of("admin.client-id", "admin.control-client-id", "admin.role-client-id",
                "android.client-id", "refresh.client-id").stream().map(key -> env.getProperty("dezhban." + key))
                .filter(Objects::nonNull).collect(Collectors.toSet());
        var boundary = new ClientReviews.Boundary(env.getRequiredProperty("dezhban.admin.management-client-id"), excluded);
        return new ClientAdministration(reviews, boundary, activity, transactions);
    }
}
