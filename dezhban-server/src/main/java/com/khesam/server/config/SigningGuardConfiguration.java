package com.khesam.server.config;

import com.khesam.server.security.authorization.SigningKeyPolicy;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.beans.factory.config.BeanFactoryPostProcessor;
import org.springframework.context.annotation.*;
import org.springframework.core.env.Environment;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.List;

@Configuration(proxyBeanMethods = false)
class SigningGuardConfiguration {
    static final String APPROVAL = "dezhban.authorization.signing-approval";

    // Must run even when IssuingConfiguration is excluded. In particular a mistaken
    // profile combination must fail before Liquibase or an offline command can run.
    @Bean
    static BeanFactoryPostProcessor signingProfiles(Environment env) {
        return factory -> {
            boolean guarded = env.matchesProfiles("signing-guard");
            if (guarded != env.containsProperty(APPROVAL)
                    || guarded && (!env.matchesProfiles("authorization-code & token-lifecycle & !authorization-lab & !migrate & !hardware-provision")
                            || !factory.containsBeanDefinition("signingMaterial")))
                throw new IllegalStateException("Incompatible signing guard configuration");
        };
    }

    @Bean
    @Profile("signing-guard")
    SigningKeyPolicy signingKeyPolicy(AuthorizationServerSettings settings, Environment env,
                                     @Value("${dezhban.authorization.key-id}") String kid) {
        List<String> approval;
        try {
            var path = Path.of(env.getRequiredProperty(APPROVAL));
            if (!path.isAbsolute() || !Files.isRegularFile(path) || Files.size(path) > 65536)
                throw new IOException();
            approval = Files.readAllLines(path, StandardCharsets.US_ASCII);
        } catch (IOException | RuntimeException unavailable) {
            throw new IllegalStateException("Signing approval unavailable");
        }
        return new SigningKeyPolicy(settings.getIssuer(), kid, approval);
    }
}
