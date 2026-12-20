package com.khesam.server.security.browser;

import com.khesam.authentication.api.LoginContext;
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

        synchronized boolean ready(UUID attempt) {
            return savedAttempt != null && savedAttempt.equals(attempt);
        }

        synchronized boolean anonymous() { return savedAttempt == null && pending == null; }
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

    public String start(HttpSession session) {
        State state;
        synchronized (session) {
            state = existing(session);
            if (state == null) {
                state = new State();
                session.setAttribute(KEY, state);
            }
        }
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
