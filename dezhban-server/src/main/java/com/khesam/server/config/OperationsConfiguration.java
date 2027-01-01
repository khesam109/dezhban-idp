package com.khesam.server.config;

import com.khesam.server.operations.*;
import com.zaxxer.hikari.HikariDataSource;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.config.MeterFilter;
import org.apache.catalina.Context;
import org.springframework.beans.factory.config.BeanFactoryPostProcessor;
import org.springframework.boot.availability.*;
import org.springframework.boot.tomcat.TomcatWebServer;
import org.springframework.boot.web.server.context.WebServerInitializedEvent;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.ApplicationListener;
import org.springframework.context.annotation.*;
import org.springframework.core.env.Environment;

import javax.sql.DataSource;
import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.nio.file.*;
import java.time.*;

@Configuration(proxyBeanMethods = false)
@Profile("operations")
class OperationsConfiguration {
    @Bean
    static BeanFactoryPostProcessor operationsBoundary(Environment env) {
        return factory -> {
            int port = env.getRequiredProperty("management.server.port", Integer.class);
            var trust = env.getRequiredProperty("management.server.ssl.trust-store");
            if (!env.matchesProfiles("authorization-code & token-lifecycle & !authorization-lab & !migrate & !hardware-provision")
                    || !factory.containsBeanDefinition("signingMaterial")
                    || port < 1 || port > 65535 || port == env.getProperty("server.port", Integer.class, 8080)
                    || !"127.0.0.1".equals(env.getProperty("management.server.address"))
                    || !"none".equalsIgnoreCase(env.getProperty("server.forward-headers-strategy"))
                    || !env.getProperty("server.ssl.enabled", Boolean.class, false)
                    || !env.getProperty("management.server.ssl.enabled", Boolean.class, false)
                    || !"need".equalsIgnoreCase(env.getProperty("management.server.ssl.client-auth"))
                    || env.getRequiredProperty("management.server.ssl.key-store").isBlank()
                    || trust.isBlank() || trust.equals(env.getProperty("management.server.ssl.key-store"))
                    || trust.equals(env.getProperty("server.ssl.key-store"))
                    || trust.equals(env.getProperty("dezhban.authorization.signing-store"))
                    || env.containsProperty("management.server.ssl.bundle")
                    || !"never".equals(env.getProperty("management.endpoint.health.show-details"))
                    || !"never".equals(env.getProperty("management.endpoint.health.show-components"))
                    || env.getProperty("management.endpoint.health.probes.add-additional-paths", Boolean.class, false)
                    || !"*".equals(env.getProperty("management.endpoints.jmx.exposure.exclude"))
                    || !"none".equals(env.getProperty("management.endpoints.access.default")))
                throw new IllegalStateException("Unsafe operations configuration");

            for (String group : new String[]{"liveness", "readiness"}) {
                String prefix = "management.endpoint.health.group." + group + ".";
                String expected = group.equals("liveness") ? "livenessState" : "livenessState,readinessState,oracleReadiness";
                if (!expected.equals(env.getProperty(prefix + "include"))
                        || env.containsProperty(prefix + "additional-path")
                        || env.containsProperty(prefix + "show-details") || env.containsProperty(prefix + "show-components"))
                    throw new IllegalStateException("Unsafe health group configuration");
            }

            // Failure of the emergency volume must leave an independent audit path.
            var emergency = directory(env, "dezhban.audit.emergency-directory");
            var restricted = directory(env, "dezhban.audit.restricted-directory");
            if (emergency.startsWith(restricted) || restricted.startsWith(emergency))
                throw new IllegalStateException("Separate protected audit directories required");
        };
    }

    private static Path directory(Environment env, String property) {
        try {
            var path = Path.of(env.getRequiredProperty(property));
            if (path.isAbsolute() && Files.isDirectory(path) && Files.isWritable(path)) return path.toRealPath();
        } catch (IOException | RuntimeException ignored) {
            // Keep storage details out of diagnostics.
        }
        throw new IllegalStateException("Protected audit directory unavailable");
    }

    @Bean(initMethod = "start", destroyMethod = "close")
    OracleReadiness oracleSampler(DataSource pool) throws IOException { return new OracleReadiness(pool); }

    @Bean
    OracleReadinessHealthIndicator oracleReadinessHealthIndicator(OracleReadiness sampler) {
        return new OracleReadinessHealthIndicator(sampler);
    }

    @Bean
    MeterFilter boundedMeters() { return SecurityMetrics.allowlist(); }

    @Bean
    SecurityMetrics securityMetrics(MeterRegistry registry, OracleReadiness sampler, DataSource pool,
                                    IssuingConfiguration.SigningMaterial signer, Clock clock, ApplicationAvailability availability) {
        var metrics = new SecurityMetrics(registry);
        metrics.gauge("dezhban.oracle.age.seconds", sampler, OracleReadiness::ageSeconds);
        metrics.gauge("dezhban.oracle.ready", sampler, s -> s.ready() ? 1 : 0);
        metrics.gauge("dezhban.issuer.ready", availability, state -> sampler.ready()
                && state.getLivenessState() == LivenessState.CORRECT
                && state.getReadinessState() == ReadinessState.ACCEPTING_TRAFFIC ? 1 : 0);
        metrics.gauge("dezhban.heap.bytes", ManagementFactory.getMemoryMXBean(), m -> m.getHeapMemoryUsage().getUsed());
        metrics.gauge("dezhban.signing.remaining.seconds", signer.expiresAt(),
                expiry -> Duration.between(clock.instant(), expiry).toSeconds());
        if (pool instanceof HikariDataSource hikari) {
            metrics.gauge("dezhban.connections.active", hikari, h -> h.getHikariPoolMXBean().getActiveConnections());
            metrics.gauge("dezhban.connections.waiting", hikari, h -> h.getHikariPoolMXBean().getThreadsAwaitingConnection());
        }
        return metrics;
    }

    @Bean
    ApplicationListener<WebServerInitializedEvent> sessionGauges(SecurityMetrics metrics) {
        return event -> {
            if (event.getApplicationContext().getServerNamespace() != null
                    || !(event.getWebServer() instanceof TomcatWebServer tomcat)) return;
            for (var child : tomcat.getTomcat().getHost().findChildren()) {
                if (child instanceof Context web && web.getManager() instanceof org.apache.catalina.session.StandardManager manager) {
                    metrics.gauge("dezhban.sessions.active", manager, m -> m.getActiveSessions());
                    metrics.gauge("dezhban.sessions.limit", manager, m -> m.getMaxActiveSessions());
                }
            }
        };
    }

    @Bean
    FilterRegistrationBean<SecurityRequestMetricsFilter> requestMetrics(SecurityMetrics metrics) {
        var filter = new FilterRegistrationBean<>(new SecurityRequestMetricsFilter(metrics));
        filter.setOrder(-110); // Outside Spring Security so rejected requests count exactly once.
        return filter;
    }
}
