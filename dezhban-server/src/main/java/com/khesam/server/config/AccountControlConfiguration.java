package com.khesam.server.config;

import com.khesam.access.api.AccountChanges;
import com.khesam.identity.api.Accounts;
import com.khesam.server.application.AccountControl;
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
@ConditionalOnProperty(name = "dezhban.admin.control-client-id")
@EnableMethodSecurity
class AccountControlConfiguration {
    @Bean @Order(3)
    SecurityFilterChain accountControlApi(HttpSecurity http, TokenActivity activity, RegisteredClientRepository clients,
            Clock clock, @Value("${dezhban.authorization.issuer}") String issuer,
            @Value("${dezhban.admin.client-id:}") String reader,
            @Value("${dezhban.admin.control-client-id}") String controller) throws Exception {
        if (controller.isBlank() || controller.equals(reader))
            throw new IllegalStateException("Account changes require a separate Sokan client");
        return SupportConfiguration.endpoint(http, clock, issuer, "/admin/accounts/change", 512,
                new ControlIntrospector(activity, clients, controller));
    }

    @Bean
    AccountControl accountControl(Accounts accounts, AccountChanges changes,
                                  TokenActivity activity, PlatformTransactionManager transactions) {
        return new AccountControl(accounts, changes, activity, transactions);
    }
}
