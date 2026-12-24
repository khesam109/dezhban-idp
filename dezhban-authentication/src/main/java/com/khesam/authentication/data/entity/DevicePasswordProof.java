package com.khesam.authentication.data.entity;

import com.khesam.authentication.api.PasswordPrincipal;
import jakarta.persistence.*;
import org.hibernate.annotations.Immutable;
import java.time.Instant;

@Entity
@Immutable
@Table(name = "DEVICE_PASSWORD_PROOF")
public class DevicePasswordProof {
    @Column(name = "USER_ID") private long user;
    @Column(name = "AUTHENTICATOR_ID") private long authenticator;
    @Column(name = "OAUTH_CLIENT_ID") private String client;
    @Column(name = "STARTED_AT") private Instant start;
    @Id @Column(name = "ATTEMPT_ID") private String attempt;

    protected DevicePasswordProof() {}

    public boolean matches(PasswordPrincipal proof, String clientId) {
        return user == proof.userId() && authenticator == proof.authenticatorId()
                && (clientId == null || clientId.equals(client)) && start.equals(proof.authenticatedAt());
    }
}
