package com.khesam.server.security.browser;

import com.khesam.authentication.api.LoginContext;
import com.khesam.grants.api.ConsentStore;
import com.khesam.authentication.api.BrowserPrincipal;
import com.khesam.authentication.api.Enrollments.Binding;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.stereotype.Component;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.LinkedHashMap;
import java.util.UUID;

/** One object per local HttpSession. Its monitor protects transitions, never hashing or database I/O. */
@Component
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public final class LoginFlowStore {
    private static final String KEY = LoginFlowStore.class.getName();
    private final Clock clock;
    private final BrowserPolicy policy;

    public LoginFlowStore(Clock clock, BrowserPolicy policy) {
        this.clock = clock;
        this.policy = policy;
    }

    private static final String NONCE = KEY + ".nonce";
    private static final SecureRandom RANDOM = new SecureRandom();

    public static byte[] binding(HttpServletRequest request) {
        var session = request.getSession(false);
        synchronized (session) {
            byte[] nonce = (byte[]) session.getAttribute(NONCE);
            if (nonce == null) {
                nonce = new byte[32];
                RANDOM.nextBytes(nonce);
                session.setAttribute(NONCE, nonce);
            }
            try {
                return MessageDigest.getInstance("SHA-256").digest(nonce);
            } catch (NoSuchAlgorithmException missing) {
                throw new IllegalStateException(missing);
            }
        }
    }

    private record Flow(UUID correlation, Instant expires, boolean sokan, AuthorizationFlow authorization) {}
    private record Continuation(String reference, UUID attempt, AuthorizationFlow authorization) {}

    static final class State {
        final Map<String, Flow> forms = new HashMap<>();
        Object pending;
        UUID savedAttempt;
        Continuation result;
        Prompt prompt;
        final LinkedHashMap<String, Disconnect> disconnects = new LinkedHashMap<>();
        Binding enrollment;
        Instant nextHardwareWindow = Instant.MIN;
        int hardwareIssues;

        // A browser changing networks still has a bounded issuance budget across all open tabs.
        synchronized boolean admitHardware(Instant now) {
            if (!now.isBefore(nextHardwareWindow)) {
                nextHardwareWindow = now.plusSeconds(60);
                hardwareIssues = 0;
            }
            if (hardwareIssues >= 10) return false;
            hardwareIssues++;
            return true;
        }

        synchronized boolean ready(UUID attempt) {
            return savedAttempt != null && savedAttempt.equals(attempt);
        }

        synchronized void discardExpiredBinding(Instant now) {
            if (pending == null && enrollment != null && !now.isBefore(enrollment.expiresAt())) enrollment = null;
        }

        synchronized boolean anonymous() { return savedAttempt == null && pending == null && enrollment == null; }
    }

    static final class Claim {
        final State state;
        private final Object owner = new Object();
        final HttpSession session;
        final String reference;
        final LoginContext context;
        final AuthorizationFlow authorization;
        final Instant expires;
        final String originalId;

        Claim(State state, HttpSession session, String reference, Flow flow, byte[] source) {
            this.state = state;
            this.session = session;
            this.reference = reference;
            this.authorization = flow.authorization();
            this.context = new LoginContext(flow.correlation(), authorization == null ? null : authorization.clientId(), source);
            this.expires = flow.expires();
            this.originalId = session.getId();
        }

        boolean current(HttpServletRequest request, Instant now) {
            synchronized (state) {
                return state.pending == owner && now.isBefore(expires) && request.getSession(false) == session
                        && session.getAttribute(KEY) == state;
            }
        }

        void publish(UUID attempt) {
            synchronized (state) {
                if (state.pending != owner || session.getAttribute(KEY) != state) throw new IllegalStateException();
                // Transfer just the winning form while publishing the rotated session. A second
                // tab can neither replace this destination nor reuse its losing form.
                if (authorization != null) state.result = new Continuation(reference, attempt, authorization);
                state.forms.clear();
                state.savedAttempt = attempt;
                state.pending = null;
            }
        }

        void release() {
            synchronized (state) {
                if (state.pending == owner) state.pending = null;
            }
        }
    }

    static State existing(HttpSession session) {
        return session == null ? null : (State) session.getAttribute(KEY);
    }

    private static State stateFor(HttpSession session) {
        State state;
        synchronized (session) {
            state = existing(session);
            if (state == null) {
                state = new State();
                session.setAttribute(KEY, state);
            }
        }
        return state;
    }

    /** Enrollment and login compete for the same anonymous browser. Never hold a monitor across I/O. */
    public static final class Reservation implements AutoCloseable {
        private final State state;
        private Reservation(State state) { this.state = state; }

        public void bind(Binding binding) {
            synchronized (state) {
                if (state.pending != this) throw new IllegalStateException();
                state.forms.clear();
                state.enrollment = binding;
            }
        }

        @Override public void close() {
            synchronized (state) {
                if (state.pending == this) state.pending = null;
            }
        }
    }

    public Reservation reserve(HttpSession session, String requestedId, Binding expected) {
        State state = stateFor(session);
        synchronized (state) {
            if (state.pending != null || state.savedAttempt != null || state.enrollment != expected
                    || !session.getId().equals(requestedId)) return null;
            var reservation = new Reservation(state);
            state.pending = reservation;
            return reservation;
        }
    }

    public Binding enrollment(HttpSession session) {
        var state = existing(session);
        if (state == null) return null;
        synchronized (state) {
            return state.enrollment;
        }
    }

    public String start(HttpSession session) { return start(session, false); }

    public String start(HttpSession session, boolean sokan) {
        return start(session, sokan, null);
    }

    public String start(HttpSession session, AuthorizationFlow authorization) {
        return start(session, authorization.sokan(), authorization);
    }

    private String start(HttpSession session, boolean sokan, AuthorizationFlow authorization) {
        State state = stateFor(session);
        synchronized (state) {
            Instant now = clock.instant();
            state.forms.values().removeIf(flow -> !now.isBefore(flow.expires()));
            if (!state.anonymous() || state.forms.size() >= policy.maxFlows()) return null;
            // Bind the account population at issuance. A form cannot switch login paths.
            String reference = UUID.randomUUID().toString();
            Instant expires = authorization == null ? now.plus(policy.flowLifetime()) : authorization.expires();
            if (!now.isBefore(expires)) return null;
            state.forms.put(reference, new Flow(UUID.randomUUID(), expires, sokan, authorization));
            return reference;
        }
    }

    public AuthorizationFlow interaction(HttpSession session, String reference, boolean cancel) {
        var state = existing(session);
        if (state == null) return null;
        synchronized (state) {
            var form = state.forms.get(reference);
            if (!state.anonymous() || form == null || form.authorization() == null) return null;
            var expired = !clock.instant().isBefore(form.expires());
            if (expired || cancel) state.forms.remove(reference);
            return expired ? null : form.authorization();
        }
    }

    /** Reusing an already published context must never manufacture a second login attempt. */
    public String resume(HttpSession session, UUID attempt, AuthorizationFlow flow) {
        var state = existing(session);
        if (state == null) return null;
        synchronized (state) {
            var now = clock.instant();
            if (!state.ready(attempt) || !now.isBefore(flow.expires())
                    || (state.result != null && now.isBefore(state.result.authorization().expires()))) return null;
            String reference = UUID.randomUUID().toString();
            state.result = new Continuation(reference, attempt, flow.reuse());
            return reference;
        }
    }

    public AuthorizationFlow consume(HttpSession session, String reference, UUID attempt) {
        var state = existing(session);
        if (state == null) return null;
        synchronized (state) {
            var result = state.result;
            if (result == null || !state.ready(attempt) || !result.attempt().equals(attempt)
                    || !result.reference().equals(reference)) return null;
            // Spend before going to Oracle. A timeout or denial cannot be replayed.
            state.result = null;
            return clock.instant().isBefore(result.authorization().expires()) ? result.authorization() : null;
        }
    }

    public record Prompt(String reference, AuthorizationFlow flow, ConsentStore.Request request, boolean remember) {}
    public record Disconnect(ConsentStore.Pair pair, long version, UUID attempt, Instant expires) {}

    public void present(HttpSession session, Prompt prompt) {
        var state = existing(session);
        if (state == null) throw new ConsentStore.Stale();
        synchronized (state) {
            if (!state.ready(prompt.request().attempt()) || !clock.instant().isBefore(prompt.flow().expires()))
                throw new ConsentStore.Stale();
            // The latest rendered prompt replaces any abandoned tab without extending its deadline.
            state.prompt = prompt;
        }
    }

    public Prompt takePrompt(HttpSession session, BrowserPrincipal proof, String reference) {
        var state = existing(session);
        if (state == null) throw new ConsentStore.Stale();
        synchronized (state) {
            var form = state.prompt;
            if (form == null || !form.reference().equals(reference) || !state.ready(proof.attemptId())
                    || !form.request().attempt().equals(proof.attemptId())
                    || !form.request().pair().subject().equals(proof.subject())) throw new ConsentStore.Stale();
            state.prompt = null;
            if (!clock.instant().isBefore(form.flow().expires())) throw new ConsentStore.Stale();
            return form;
        }
    }

    public String disconnectForm(HttpSession session, BrowserPrincipal proof, ConsentStore.Relationship row) {
        var state = existing(session);
        if (state == null) throw new ConsentStore.Stale();
        synchronized (state) {
            if (!state.ready(proof.attemptId()) || !row.pair().subject().equals(proof.subject()))
                throw new ConsentStore.Stale();
            String reference = UUID.randomUUID().toString();
            state.disconnects.values().removeIf(item -> item.pair().equals(row.pair())
                    || !clock.instant().isBefore(item.expires()));
            if (state.disconnects.size() >= 64) state.disconnects.pollFirstEntry();
            state.disconnects.put(reference, new Disconnect(row.pair(), row.latest().version(),
                    proof.attemptId(), clock.instant().plus(policy.flowLifetime())));
            return reference;
        }
    }

    public Disconnect takeDisconnect(HttpSession session, BrowserPrincipal proof, String reference) {
        var state = existing(session);
        if (state == null) throw new ConsentStore.Stale();
        synchronized (state) {
            var form = state.disconnects.remove(reference);
            if (form == null || !state.ready(proof.attemptId()) || !form.attempt().equals(proof.attemptId())
                    || !form.pair().subject().equals(proof.subject()) || !clock.instant().isBefore(form.expires()))
                throw new ConsentStore.Stale();
            return form;
        }
    }

    public UUID correlation(HttpSession session, String reference) { return correlation(session, reference, false); }

    public UUID correlation(HttpSession session, String reference, boolean sokan) {
        State state = existing(session);
        if (state == null) return null;
        synchronized (state) {
            var flow = state.forms.get(reference);
            var now = clock.instant();
            if (!state.anonymous() || flow == null || flow.sokan() != sokan || !now.isBefore(flow.expires())) return null;
            if (sokan && !state.admitHardware(now)) return null;
            return flow.correlation();
        }
    }

    Claim claim(HttpSession session, String reference, byte[] source) { return claim(session, reference, source, false); }

    Claim claim(HttpSession session, String reference, byte[] source, boolean sokan) {
        State state = existing(session);
        if (state == null) return null;
        synchronized (state) {
            var flow = state.forms.get(reference);
            if (!state.anonymous() || flow == null || flow.sokan() != sokan || !clock.instant().isBefore(flow.expires())) return null;
            var claim = new Claim(state, session, reference, flow, source);
            state.pending = claim.owner;
            return claim;
        }
    }
}
