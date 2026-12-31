package com.khesam.server.config;

import com.khesam.grants.api.SigningKeyUsage;
import com.khesam.server.security.authorization.SigningKeyPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.beans.factory.support.RootBeanDefinition;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;

import java.nio.file.*;
import java.security.*;
import java.time.*;
import java.util.*;

import static org.assertj.core.api.Assertions.*;

class SigningGuardConfigurationTest {
    private static final String ISSUER = "https://issuer.example";

    @Test void checkProfilesEvenWhenIssuingConfigurationIsAbsent() {
        var env = new MockEnvironment();
        var factory = new DefaultListableBeanFactory();
        Runnable validate = () -> SigningGuardConfiguration.signingProfiles(env).postProcessBeanFactory(factory);
        validate.run();
        env.setActiveProfiles("signing-guard", "authorization-code", "token-lifecycle");
        assertThatThrownBy(validate::run).hasMessage("Incompatible signing guard configuration");
        env.setProperty(SigningGuardConfiguration.APPROVAL, "/approval");
        assertThatThrownBy(validate::run).hasMessage("Incompatible signing guard configuration");
        factory.registerBeanDefinition("signingMaterial", new RootBeanDefinition(IssuingConfiguration.SigningMaterial.class));
        validate.run();
        for (String excluded : List.of("authorization-lab", "hardware-provision", "migrate")) {
            env.setActiveProfiles("signing-guard", "authorization-code", "token-lifecycle", excluded);
            assertThatThrownBy(validate::run).hasMessage("Incompatible signing guard configuration");
        }
        env.setActiveProfiles("authorization-code", "token-lifecycle");
        assertThatThrownBy(validate::run).hasMessage("Incompatible signing guard configuration");
        env.setActiveProfiles("signing-guard", "authorization-code");
        assertThatThrownBy(validate::run).hasMessage("Incompatible signing guard configuration");
    }

    @Test void unreadableApprovalDoesNotDisclosePath(@TempDir Path temp) throws Exception {
        var settings = AuthorizationServerSettings.builder().issuer(ISSUER).build();
        var invalid = Files.write(temp.resolve("invalid"), new byte[]{(byte) 0xff});
        for (String file : List.of("relative", temp.toString(), temp.resolve("missing").toString(), invalid.toString())) {
            var env = new MockEnvironment().withProperty(SigningGuardConfiguration.APPROVAL, file);
            assertThatThrownBy(() -> new SigningGuardConfiguration().signingKeyPolicy(settings, env, "current"))
                    .hasMessage("Signing approval unavailable").hasNoCause();
        }
    }

    @Test void neverLoadASecondPrivateKeyOrSubstitutedMaterial(@TempDir Path temp) throws Exception {
        var store = temp.resolve("guard.p12");
        var password = UUID.randomUUID().toString();
        var builder = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-keystore", store.toString(), "-storetype", "PKCS12", "-storepass:env", "TEST_SECRET",
                "-alias", "current", "-keyalg", "RSA", "-keysize", "3072", "-dname", "CN=Guard", "-validity", "2");
        builder.environment().put("TEST_SECRET", password);
        assertThat(builder.inheritIO().start().waitFor()).isZero();

        var beans = new DefaultListableBeanFactory();
        var policy = new SigningKeyPolicy(ISSUER, "current",
                List.of("issuer " + ISSUER, "active current", "key current " + "0".repeat(64)));
        beans.registerSingleton("approval", policy);
        SigningKeyUsage noQuery = margin -> fail("candidate must be rejected before Oracle");
        var config = new IssuingConfiguration();
        var provider = beans.getBeanProvider(SigningKeyPolicy.class);
        assertThatThrownBy(() -> config.signingMaterial(store, password, "current", "", provider, noQuery, Clock.systemUTC()))
                .hasMessage("Signing release fingerprint mismatch");
        assertThatThrownBy(() -> config.signingMaterial(store, "incorrect", "current", "", provider, noQuery, Clock.systemUTC()))
                .hasMessage("Signing material unavailable").hasNoCause();
        var keys = KeyStore.getInstance(store.toFile(), password.toCharArray());
        keys.setKeyEntry("forgotten", keys.getKey("current", password.toCharArray()), password.toCharArray(),
                keys.getCertificateChain("current"));
        try (var out = Files.newOutputStream(store)) { keys.store(out, password.toCharArray()); }
        assertThatThrownBy(() -> config.signingMaterial(store, password, "current", "", provider, noQuery, Clock.systemUTC()))
                .hasMessage("Unexpected signing store entries");
    }
}
