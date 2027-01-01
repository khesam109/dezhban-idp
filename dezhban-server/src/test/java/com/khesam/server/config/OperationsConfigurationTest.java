package com.khesam.server.config;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.beans.factory.support.RootBeanDefinition;
import org.springframework.core.io.support.ResourcePropertySource;
import org.springframework.mock.env.MockEnvironment;

import java.nio.file.*;
import java.util.Map;
import static org.assertj.core.api.Assertions.*;

class OperationsConfigurationTest {
    private final MockEnvironment env = new MockEnvironment();
    private final DefaultListableBeanFactory factory = new DefaultListableBeanFactory();

    @BeforeEach void setup(@TempDir Path temp) throws Exception {
        env.getPropertySources().addLast(new ResourcePropertySource("classpath:application-operations.properties"));
        env.getPropertySources().addLast(new ResourcePropertySource("classpath:application.properties"));
        env.setActiveProfiles("operations", "authorization-code", "token-lifecycle");
        env.withProperty("server.ssl.enabled", "true")
                .withProperty("management.server.ssl.key-store", "management.p12")
                .withProperty("management.server.ssl.trust-store", "agent.p12")
                .withProperty("dezhban.audit.emergency-directory", Files.createDirectory(temp.resolve("markers")).toString())
                .withProperty("dezhban.audit.restricted-directory", Files.createDirectory(temp.resolve("log")).toString());
        factory.registerBeanDefinition("signingMaterial", new RootBeanDefinition(IssuingConfiguration.SigningMaterial.class));
    }

    private void validate() {
        ManagementSecurityConfiguration.preventUnprotectedListener(env).postProcessBeanFactory(factory);
        OperationsConfiguration.operationsBoundary(env).postProcessBeanFactory(factory);
    }

    @Test void rejectUnsafeOverrides() {
        validate();
        Map.of("management.server.port", "8080", "management.server.address", "0.0.0.0",
                "management.server.ssl.client-auth", "want", "management.server.ssl.enabled", "false",
                "management.server.ssl.trust-store", "management.p12",
                "management.endpoint.health.probes.add-additional-paths", "true",
                "management.endpoint.health.group.liveness.include", "db",
                "management.endpoint.health.group.readiness.show-details", "always",
                "management.endpoints.jmx.exposure.exclude", "", "server.forward-headers-strategy", "native")
                .forEach((key, value) -> {
                    var setting = new org.springframework.core.env.MapPropertySource("override", Map.of(key, value));
                    env.getPropertySources().addFirst(setting);
                    assertThatThrownBy(this::validate).as(key).isInstanceOf(IllegalStateException.class);
                    env.getPropertySources().remove("override");
                });
        env.setProperty("dezhban.audit.restricted-directory", env.getRequiredProperty("dezhban.audit.emergency-directory"));
        assertThatThrownBy(this::validate).hasMessage("Separate protected audit directories required");
    }

    @Test void rejectUnprotectedAndNonIssuerModes() {
        for (String invalid : new String[]{"migrate", "authorization-lab", "hardware-provision"}) {
            env.setActiveProfiles("operations", "authorization-code", "token-lifecycle", invalid);
            assertThatThrownBy(this::validate).hasMessage("Unsafe operations configuration");
        }
        env.setActiveProfiles("authorization-code", "token-lifecycle");
        assertThatThrownBy(this::validate).hasMessage("Management listener requires operations profile");
    }
}
