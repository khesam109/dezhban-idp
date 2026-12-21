package com.khesam.server.config;

import com.khesam.authentication.api.Enrollments;
import com.khesam.authentication.api.Mofatesh;
import com.khesam.authentication.domain.EnrollmentPolicy;
import com.khesam.server.integration.MofateshClient;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.*;
import org.springframework.http.HttpMethod;
import org.springframework.core.annotation.Order;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.util.*;
import java.util.stream.Collectors;

import static java.nio.charset.StandardCharsets.UTF_8;

@Configuration(proxyBeanMethods = false)
@Profile("enrollment & !migrate")
@EnableScheduling
class EnrollmentConfiguration {
    @Bean
    EnrollmentPolicy enrollmentPolicy(@Value("${dezhban.enrollment.key-id}") String activeKey,
                                      @Value("${dezhban.enrollment.keys-file}") Path keyFile,
                                      @Value("${dezhban.enrollment.blocklist}") Path blocklist) throws IOException {
        var keys = new Properties();
        try (var reader = Files.newBufferedReader(keyFile)) { keys.load(reader); }
        var values = new HashMap<String, String>();
        keys.stringPropertyNames().forEach(name -> values.put(name, keys.getProperty(name)));
        try (var lines = Files.lines(blocklist)) {
            return new EnrollmentPolicy(activeKey, values, lines.map(String::strip).filter(s -> !s.isEmpty())
                    .map(s -> s.toLowerCase(Locale.ROOT)).collect(Collectors.toSet()));
        }
    }

    @Bean(destroyMethod = "close")
    HttpClient mofateshHttp(@Value("${dezhban.enrollment.ca-file:}") String ca) throws Exception {
        var builder = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3))
                .followRedirects(HttpClient.Redirect.NEVER);
        if (!ca.isBlank()) {
            // A private CA is scoped to this client. Standard hostname checking remains in effect.
            var trust = KeyStore.getInstance(KeyStore.getDefaultType());
            trust.load(null, null);
            try (var in = Files.newInputStream(Path.of(ca))) {
                trust.setCertificateEntry("mofatesh", CertificateFactory.getInstance("X.509").generateCertificate(in));
            }
            var managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            managers.init(trust);
            var context = SSLContext.getInstance("TLS");
            context.init(null, managers.getTrustManagers(), null);
            builder.sslContext(context);
        }
        return builder.build();
    }

    @Bean
    Mofatesh mofatesh(@Qualifier("mofateshHttp") HttpClient client,
                      @Value("${dezhban.enrollment.endpoint}") URI endpoint,
                      @Value("${dezhban.enrollment.lookup-token}") String lookup,
                      @Value("${dezhban.enrollment.issue-token}") String issue) {
        if (!issue.matches("[a-zA-Z0-9_-]{43,256}") || !lookup.matches("[a-zA-Z0-9_-]{43,256}")
                || issue.equals(lookup)) throw new IllegalArgumentException("Use separate random service credentials");
        return new MofateshClient(client, endpoint, lookup);
    }

    @Bean
    @Order(5)
    SecurityFilterChain enrollmentIssuer(HttpSecurity http,
            @Value("${dezhban.enrollment.issue-token}") String credential) throws Exception {
        byte[] expected = ("Bearer " + credential).getBytes(UTF_8);
        // No cookie, form login or user identity can authorize this single machine operation.
        return http.securityMatcher("/internal/mobile-enrollments")
                .sessionManagement(m -> m.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .securityContext(AbstractHttpConfigurer::disable)
                .csrf(AbstractHttpConfigurer::disable).logout(AbstractHttpConfigurer::disable)
                .requestCache(AbstractHttpConfigurer::disable)
                .exceptionHandling(e -> e.authenticationEntryPoint((req, res, ex) -> res.setStatus(403)))
                .authorizeHttpRequests(rules -> rules.requestMatchers(HttpMethod.POST, "/internal/mobile-enrollments")
                        .access((authentication, context) -> {
                            var request = context.getRequest();
                            var values = Collections.list(request.getHeaders("Authorization"));
                            return new AuthorizationDecision(request.isSecure() && values.size() == 1
                                    && MessageDigest.isEqual(expected, values.getFirst().getBytes(UTF_8)));
                        }).anyRequest().denyAll())
                .build();
    }

    @Bean
    ExpirySweep expirySweep(Enrollments enrollments) { return new ExpirySweep(enrollments); }

    record ExpirySweep(Enrollments enrollments) {
        @Scheduled(fixedDelay = 30_000)
        public void expire() {
            try {
                enrollments.expireBatch();
            } catch (RuntimeException unavailable) {
                System.getLogger(ExpirySweep.class.getName()).log(System.Logger.Level.ERROR, "Enrollment sweep unavailable");
            }
        }
    }
}
