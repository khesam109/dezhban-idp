package com.khesam.server.security.browser;

import com.khesam.authentication.api.LoginContext;
import com.khesam.authentication.api.Enrollments.Binding;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.stereotype.Component;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;

import java.time.Clock;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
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

    private record Flow(UUID correlation, Instant expires) {}

    static final class State {
        final Map<String, Flow> forms = new HashMap<>();
        Object pending;
        UUID savedAttempt;
        Binding enrollment;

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
        final Instant expires;
        final String originalId;

        Claim(State state, HttpSession session, String reference, Flow flow, byte[] source) {
            this.state = state;
            this.session = session;
            this.reference = reference;
            this.context = new LoginContext(flow.correlation(), null, source);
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

    public String start(HttpSession session) {
        State state = stateFor(session);
        synchronized (state) {
            Instant now = clock.instant();
            state.forms.values().removeIf(flow -> !now.isBefore(flow.expires()));
            if (!state.anonymous() || state.forms.size() >= policy.maxFlows()) return null;
            // The only continuation in this phase is /account. Never read a target from the form.
            String reference = UUID.randomUUID().toString();
            state.forms.put(reference, new Flow(UUID.randomUUID(), now.plus(policy.flowLifetime())));
            return reference;
        }
    }

    public UUID correlation(HttpSession session, String reference) {
        State state = existing(session);
        if (state == null) return null;
        synchronized (state) {
            var flow = state.forms.get(reference);
            return state.anonymous() && flow != null && clock.instant().isBefore(flow.expires())
                    ? flow.correlation() : null;
        }
    }

    Claim claim(HttpSession session, String reference, byte[] source) {
        State state = existing(session);
        if (state == null) return null;
        synchronized (state) {
            var flow = state.forms.get(reference);
            if (!state.anonymous() || flow == null || !clock.instant().isBefore(flow.expires())) return null;
            var claim = new Claim(state, session, reference, flow, source);
            state.pending = claim.owner;
            return claim;
        }
    }
}
