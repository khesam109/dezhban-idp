package com.khesam.server.config;

import com.khesam.access.api.RoleChanges;
import com.khesam.identity.api.Accounts;
import com.khesam.server.application.RoleDelegation;
import com.khesam.server.security.admin.*;
import com.khesam.server.security.authorization.TokenActivity;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.*;
import org.springframework.context.annotation.*;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.transaction.PlatformTransactionManager;

import java.time.Clock;

@Configuration(proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@Profile(SupportIntrospector.PROFILE)
@ConditionalOnProperty(name = "dezhban.admin.role-client-id")
@EnableMethodSecurity
class RoleDelegationConfiguration {
    @Bean @Order(2)
    SecurityFilterChain roleDelegationApi(HttpSecurity http, TokenActivity activity, RegisteredClientRepository clients,
            Clock clock, @Value("${dezhban.authorization.issuer}") String issuer,
            @Value("${dezhban.admin.client-id:}") String reader,
            @Value("${dezhban.admin.control-client-id:}") String controller,
            @Value("${dezhban.admin.role-client-id}") String manager) throws Exception {
        if (manager.isBlank() || manager.equals(reader) || manager.equals(controller))
            throw new IllegalStateException("Role changes require a separate Sokan client");
        return SupportConfiguration.endpoint(http, clock, issuer, "/admin/accounts/roles", 512,
                new ControlIntrospector(activity, clients, manager, RoleChanges.SCOPE));
    }

    @Bean
    RoleDelegation roleDelegation(Accounts accounts, RoleChanges changes,
                                  TokenActivity activity, PlatformTransactionManager transactions) {
        return new RoleDelegation(accounts, changes, activity, transactions);
    }
}
