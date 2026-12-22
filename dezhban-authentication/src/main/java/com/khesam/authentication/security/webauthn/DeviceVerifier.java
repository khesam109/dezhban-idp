package com.khesam.authentication.security.webauthn;

import com.khesam.authentication.api.WebAuthn.*;
import com.webauthn4j.WebAuthnManager;
import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.credential.CredentialRecordImpl;
import com.webauthn4j.data.*;
import com.webauthn4j.data.attestation.AttestationObject;
import com.webauthn4j.data.attestation.authenticator.*;
import com.webauthn4j.data.attestation.statement.PackedAttestationStatement;
import com.webauthn4j.data.client.Origin;
import com.webauthn4j.data.client.challenge.DefaultChallenge;
import com.webauthn4j.server.ServerProperty;
import com.webauthn4j.verifier.attestation.statement.packed.PackedAttestationStatementVerifier;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

import java.util.Arrays;
import java.util.Base64;
import java.util.List;

import static com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier.ES256;

/** WebAuthn4J verifies the protocol and signatures. Dezhban adds the narrower device acceptance rules. */
@Component
@Profile("webauthn & !migrate")
public final class DeviceVerifier {
    private static final JsonMapper JSON = JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build();
    private final ObjectConverter converter = new ObjectConverter();
    private final WebAuthnManager manager;
    private final AttestationPolicy policy;

    public DeviceVerifier(AttestationPolicy policy) {
        this.policy = policy;
        manager = new WebAuthnManager(List.of(new PackedAttestationStatementVerifier()), policy::check,
                self -> { throw new Denied(); }, List.of(), List.of(), converter);
    }

    public record Key(byte[] id, byte[] fingerprint, byte[] cose, byte[] model, AttestationObject object) {
        public long count() { return object.getAuthenticatorData().getSignCount(); }
    }

    public static byte[] decode(String encoded, int max) {
        if (encoded == null || encoded.isEmpty() || encoded.length() > (max * 4 + 2) / 3) throw new Denied();
        try {
            var bytes = Base64.getUrlDecoder().decode(encoded);
            if (!Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).equals(encoded)) throw new Denied();
            return bytes;
        } catch (IllegalArgumentException invalid) {
            throw new Denied();
        }
    }

    public Key create(byte[] challenge, Creation response, byte[] attestation, byte[] clientData) {
        try {
            client(clientData, response.attachment(), "webauthn.create");
            var parameters = new RegistrationParameters(server(challenge),
                    List.of(new PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, ES256)), true, true);
            var object = manager.verify(new RegistrationRequest(attestation, clientData), parameters).getAttestationObject();
            var key = inspect(object);
            if (!Arrays.equals(key.id(), decode(response.rawId(), 1023))) throw new Denied();
            return key;
        } catch (RuntimeException invalid) {
            throw new Denied();
        }
    }

    /** Re-evaluate the approved model, batch and revocation material against stored evidence. */
    public Key restore(byte[] attestation) {
        try {
            var object = converter.getCborMapper().readValue(attestation, AttestationObject.class);
            if (!(object.getAttestationStatement() instanceof PackedAttestationStatement packed)) throw new Denied();
            policy.check(object.getAuthenticatorData().getAttestedCredentialData().getAaguid(), packed, null);
            return inspect(object);
        } catch (RuntimeException invalid) {
            throw new Denied();
        }
    }

    private Key inspect(AttestationObject object) {
        var data = object.getAuthenticatorData();
        flags(data);
        var credential = data.getAttestedCredentialData();
        if (!(credential.getCOSEKey() instanceof EC2COSEKey key) || key.getD() != null
                || !ES256.equals(key.getAlgorithm()) || key.getCurve() != Curve.SECP256R1
                || credential.getCredentialId().length == 0 || credential.getCredentialId().length > 1023) throw new Denied();
        // Compare the decoded key, independent of CBOR field order or credential ID.
        return new Key(credential.getCredentialId(), AttestationPolicy.digest(key.getPublicKey().getEncoded()),
                converter.getCborMapper().writeValueAsBytes(key), credential.getAaguid().getBytes(), object);
    }

    public long verify(byte[] challenge, Assertion response, Key key, long count, byte[] owner, boolean discoverable) {
        try {
            var clientData = decode(response.clientData(), 2048);
            client(clientData, response.attachment(), "webauthn.get");
            var id = decode(response.rawId(), 1023);
            // An allow-list confirmation may omit the handle. Usernameless login must supply it.
            var handle = "".equals(response.userHandle()) ? null : decode(response.userHandle(), 16);
            if (!Arrays.equals(id, key.id()) || ((discoverable || handle != null) && !Arrays.equals(owner, handle))) {
                throw new Denied();
            }
            var data = key.object().getAuthenticatorData();
            var record = new CredentialRecordImpl(key.object().getAttestationStatement(), true, false, false, count,
                    data.getAttestedCredentialData(), data.getExtensions(), null, null, null);
            var request = new AuthenticationRequest(id, handle, decode(response.authData(), 2048),
                    clientData, decode(response.signature(), 128));
            var result = manager.verify(request, new AuthenticationParameters(server(challenge), record,
                    List.of(id), true, true)).getAuthenticatorData();
            flags(result);
            if (result.isFlagAT() || (result.getSignCount() <= count && count != 0)) throw new Denied();
            return result.getSignCount();
        } catch (RuntimeException invalid) {
            throw new Denied();
        }
    }

    private ServerProperty server(byte[] challenge) {
        return new ServerProperty(new Origin(policy.origin()), policy.rpId(), new DefaultChallenge(challenge));
    }

    private void client(byte[] bytes, String attachment, String type) {
        var json = JSON.readTree(bytes);
        if (!"platform".equals(attachment) || !type.equals(json.path("type").asString(""))
                || !policy.origin().equals(json.path("origin").asString("")) || json.has("topOrigin")
                || (json.has("crossOrigin") && (!json.get("crossOrigin").isBoolean() || json.get("crossOrigin").asBoolean()))) throw new Denied();
    }

    private static void flags(AuthenticatorData<?> data) {
        // BE is eligibility. A key that has not yet been backed up can still sync later.
        if (!data.isFlagUP() || !data.isFlagUV() || data.isFlagBE() || data.isFlagBS() || data.isFlagED()) {
            throw new Denied();
        }
    }
}
