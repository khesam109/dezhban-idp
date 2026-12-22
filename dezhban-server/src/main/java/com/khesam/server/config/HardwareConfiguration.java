package com.khesam.server.config;

import com.khesam.authentication.api.CertificateStatus;
import com.khesam.authentication.api.HardwareTokens.*;
import com.khesam.authentication.security.hardware.*;
import com.khesam.server.integration.HardwareStatusClient;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.*;

import java.net.URI;
import java.net.http.HttpClient;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;

@Configuration(proxyBeanMethods = false)
@Profile("(hardware | hardware-provision) & !migrate")
class HardwareConfiguration {
    @Bean
    HardwarePolicy hardwarePolicy(@Value("${dezhban.hardware.audience}") String audience,
                                  @Value("${dezhban.hardware.revision}") String revision,
                                  @Value("${dezhban.hardware.trust-profile}") String profile,
                                  @Value("${dezhban.hardware.format}") Format format,
                                  @Value("${dezhban.hardware.scheme}") Scheme scheme) {
        return new HardwarePolicy(audience, revision, profile, format, scheme);
    }

    @Bean(destroyMethod = "close")
    HttpClient hardwareHttp() {
        return HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2))
                .followRedirects(HttpClient.Redirect.NEVER).build();
    }

    @Bean
    CertificateStatus certificateStatus(@Qualifier("hardwareHttp") HttpClient http,
            @Value("${dezhban.hardware.validator-url}") URI endpoint,
            @Value("${dezhban.hardware.validator-token}") String token) {
        return new HardwareStatusClient(http, endpoint, token);
    }

    @Bean
    HardwareTrust hardwareTrust(@Value("${dezhban.hardware.ca-chain}") Path chain,
                                @Value("${dezhban.hardware.policy-oid}") String oid,
                                HardwarePolicy policy, Clock clock, CertificateStatus validator) throws Exception {
        return new HardwareTrust(chain, oid, policy.profile(), clock, validator);
    }
}
