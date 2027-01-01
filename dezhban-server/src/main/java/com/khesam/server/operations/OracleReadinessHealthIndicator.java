package com.khesam.server.operations;

import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;

public record OracleReadinessHealthIndicator(OracleReadiness sampler) implements HealthIndicator {
    @Override public Health health() {
        return sampler.ready() ? Health.up().build() : Health.down().build();
    }
}
