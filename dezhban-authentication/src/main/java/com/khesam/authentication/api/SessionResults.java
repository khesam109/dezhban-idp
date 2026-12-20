package com.khesam.authentication.api;

/** Internal browser completion boundary. Only a successful provider proof can reach it. */
public interface SessionResults {
    enum Reason {
        CONTEXT_SAVED, FLOW_INVALIDATED, SESSION_STRATEGY_FAILED, CONTEXT_SAVE_FAILED, EVIDENCE_REJECTED
    }

    void record(PasswordPrincipal proof, Reason reason);
}
