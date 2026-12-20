package com.khesam.server.security.browser;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

import java.time.Duration;

@ConfigurationProperties("dezhban.browser")
public record BrowserPolicy(@DefaultValue("10000") int maxSessions,
                            @DefaultValue("5m") Duration flowLifetime,
                            @DefaultValue("5") int maxFlows,
                            @DefaultValue("15m") Duration idle,
                            @DefaultValue("8h") Duration absolute,
                            @DefaultValue("120") int formsPerMinute,
                            @DefaultValue("60") int submissionsPerMinute,
                            @DefaultValue("15") int identifierPerMinute) {
    public BrowserPolicy {
        if (maxSessions < 1 || maxFlows < 1 || flowLifetime.toSeconds() < 1 || idle.toSeconds() < 1
                || idle.toSeconds() > Integer.MAX_VALUE || absolute.compareTo(idle) < 0
                || formsPerMinute < 1 || submissionsPerMinute < 1 || identifierPerMinute < 1) {
            throw new IllegalArgumentException("Invalid browser session limits");
        }
    }
}
