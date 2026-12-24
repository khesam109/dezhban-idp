package com.khesam.authentication.application;

import com.khesam.authentication.api.DeviceBound.Handoff;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.util.HashMap;
import java.util.Map;

import static com.khesam.authentication.domain.DeviceDenied.require;
import static com.khesam.authentication.domain.LoginReason.INELIGIBLE;
import static com.khesam.authentication.security.devicebound.DeviceProof.encode;

/** Single-node admission control. Use trusted source tags only. No password lockout side effects. */
@Component
class DeviceLimits {
    private final Clock clock;
    private final Map<String, Integer> counts = new HashMap<>();
    private long minute;

    DeviceLimits(Clock clock) { this.clock = clock; }

    void request(Handoff flow) {
        require(flow.context().sourceTag() != null, INELIGIBLE);
        take("source:" + encode(flow.context().sourceTag()), 120);
        take("installation:" + flow.installationTag(), 30);
    }

    void account(long id) { take("account:" + id, 20); }

    private synchronized void take(String bucket, int limit) {
        long current = clock.instant().getEpochSecond() / 60;
        if (current > minute) {
            minute = current;
            counts.clear();
        }
        int count = counts.getOrDefault(bucket, 0);
        require(count < limit && (count > 0 || counts.size() < 100_000), INELIGIBLE);
        counts.put(bucket, count + 1);
    }
}
