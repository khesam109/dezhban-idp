package com.khesam.server.operations;

import com.khesam.authentication.api.AuditSignals;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.Meter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import io.micrometer.core.instrument.config.MeterFilter;
import io.micrometer.core.instrument.config.MeterFilterReply;

import java.time.Duration;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.function.ToDoubleFunction;
import java.util.stream.Collectors;

/** Operational signals only. The registry never sees user-controlled label values. */
public final class SecurityMetrics implements AuditSignals {
    public enum Operation { AUTHORIZE, TOKEN, INTROSPECT, REVOKE, LOGIN }
    private enum Outcome { SUCCESS, REJECTED, THROTTLED, UNAVAILABLE }
    private static final Set<String> GAUGES = Set.of("dezhban.heap.bytes", "dezhban.sessions.active",
            "dezhban.sessions.limit", "dezhban.connections.active", "dezhban.connections.waiting",
            "dezhban.issuer.ready", "dezhban.oracle.age.seconds", "dezhban.oracle.ready", "dezhban.signing.remaining.seconds");
    private static final String REQUESTS = "dezhban.requests";
    private static final String DECISIONS = "dezhban.introspection";
    private static final String AUDIT = "dezhban.audit.failures";
    private static final Set<String> OPERATIONS = names(Operation.values());
    private static final Set<String> OUTCOMES = names(Outcome.values());
    private static final Set<String> FAILURES = names(Failure.values());

    private final MeterRegistry registry;

    private final Map<Operation, Map<Outcome, Timer>> timers = new EnumMap<>(Operation.class);

    public SecurityMetrics(MeterRegistry registry) {
        this.registry = registry;
        // Pre-register the finite series so alerts see a zero baseline. Keep
        // histogram construction and tag allocation off the introspection path.
        for (Failure failure : Failure.values()) safely(() -> registry.counter(AUDIT, "failure", failure.name()));
        for (Operation op : Operation.values()) {
            var outcomes = new EnumMap<Outcome, Timer>(Outcome.class);
            timers.put(op, outcomes);
            for (Outcome outcome : Outcome.values()) {
                safely(() -> outcomes.put(outcome, Timer.builder(REQUESTS)
                        .tags("operation", op.name(), "outcome", outcome.name())
                        .serviceLevelObjectives(Duration.ofMillis(10), Duration.ofMillis(50), Duration.ofMillis(100),
                                Duration.ofMillis(250), Duration.ofMillis(500), Duration.ofSeconds(1), Duration.ofSeconds(3))
                        .register(registry)));
            }
        }
    }

    private static Set<String> names(Enum<?>[] values) {
        return Arrays.stream(values).map(Enum::name).collect(Collectors.toUnmodifiableSet());
    }

    /** Filter at registration, before a series can consume memory. Aggregate GC
     * pauses across collectors and JVM-specific cause strings. */
    public static MeterFilter allowlist() {
        return new MeterFilter() {
            @Override public Meter.Id map(Meter.Id id) {
                return id.getName().equals("jvm.gc.pause") ? id.replaceTags(List.of()) : id;
            }

            @Override public MeterFilterReply accept(Meter.Id id) {
                var count = id.getTags().size();
                boolean safe = switch (id.getName()) {
                    case REQUESTS -> count == 2 && allowed(id, "operation", OPERATIONS) && allowed(id, "outcome", OUTCOMES);
                    case DECISIONS -> count == 1 && allowed(id, "decision", Set.of("active", "inactive"));
                    case AUDIT -> count == 1 && allowed(id, "failure", FAILURES);
                    case "jvm.gc.pause" -> count == 0;
                    default -> count == 0 && GAUGES.contains(id.getName());
                };
                return safe ? MeterFilterReply.NEUTRAL : MeterFilterReply.DENY;
            }
        };
    }

    private static boolean allowed(Meter.Id id, String tag, Set<String> values) {
        String value = id.getTag(tag);
        return value != null && values.contains(value);
    }

    public <T> void gauge(String name, T source, ToDoubleFunction<T> read) {
        safely(() -> Gauge.builder(name, source, read).strongReference(true).register(registry));
    }

    @Override public void failed(Failure failure) {
        safely(() -> registry.counter(AUDIT, "failure", failure.name()).increment());
    }

    public void decision(boolean active) {
        safely(() -> registry.counter(DECISIONS, "decision", active ? "active" : "inactive").increment());
    }

    public void request(Operation operation, int status, boolean published, long nanos) {
        var outcome = status >= 500 ? Outcome.UNAVAILABLE : status == 429 ? Outcome.THROTTLED
                : status >= 400 || operation == Operation.LOGIN && !published ? Outcome.REJECTED : Outcome.SUCCESS;
        Timer timer = timers.get(operation).get(outcome);
        if (timer != null) safely(() -> timer.record(nanos, TimeUnit.NANOSECONDS));
    }

    private static void safely(Runnable action) {
        try {
            action.run();
        } catch (RuntimeException ignored) {
            // A recorder failure must never change an authentication decision or transaction.
        }
    }
}
