package com.khesam.authentication.security.devicebound;

import com.khesam.authentication.api.DeviceBound.Handoff;
import com.khesam.authentication.domain.DeviceDenied;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;

import static com.khesam.authentication.domain.DeviceDenied.require;
import static com.khesam.authentication.domain.LoginReason.*;
import static java.nio.charset.StandardCharsets.UTF_8;

public final class DeviceProof {
    private static final SecureRandom RANDOM = new SecureRandom();

    private DeviceProof() {}

    public static byte[] random() {
        var bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    public static String encode(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static byte[] decode(String value, int max) {
        require(value != null && !value.isEmpty() && value.length() <= (max * 4 + 2) / 3, INVALID_SIGNATURE);
        try {
            byte[] bytes = Base64.getUrlDecoder().decode(value);
            require(bytes.length <= max && encode(bytes).equals(value), INVALID_SIGNATURE);
            return bytes;
        } catch (IllegalArgumentException ex) {
            throw new DeviceDenied(INVALID_SIGNATURE);
        }
    }

    public static byte[] digest(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (NoSuchAlgorithmException missing) {
            throw new IllegalStateException(missing);
        }
    }

    // Domain separation plus 32-bit big-endian byte lengths prevent ambiguous concatenation.
    public static byte[] fields(String domain, Object... fields) {
        try {
            var hash = MessageDigest.getInstance("SHA-256");
            hash.update(("dezhban.device.v1/" + domain + "\0").getBytes(UTF_8));
            for (var field : fields) {
                var bytes = field instanceof byte[] data ? data : field.toString().getBytes(UTF_8);
                hash.update(ByteBuffer.allocate(4).putInt(bytes.length).array());
                hash.update(bytes);
            }
            return hash.digest();
        } catch (NoSuchAlgorithmException missing) {
            throw new IllegalStateException(missing);
        }
    }

    public static byte[] binding(Handoff f) {
        return fields("flow-v2", f.requestDigest(), f.policyVersion(), f.issuer(), f.transaction(), f.registration(), f.revision(), f.context().oauthClientId(),
                f.context().correlationId(), f.deadline(), f.installationTag(), f.installationSpki(), f.profile(),
                f.password() == null ? "" : fields("password", f.password().attemptId(), f.password().userId(),
                        f.password().authenticatorId(), f.password().subject(), f.password().authenticatedAt()));
    }

    public static PublicKey key(byte[] spki) {
        try {
            require(spki.length == 91, INVALID_SIGNATURE);
            var info = SubjectPublicKeyInfo.getInstance(spki);
            require(X9ObjectIdentifiers.id_ecPublicKey.equals(info.getAlgorithm().getAlgorithm())
                    && X9ObjectIdentifiers.prime256v1.equals(info.getAlgorithm().getParameters())
                    && info.getPublicKeyData().getOctets()[0] == 4, INVALID_SIGNATURE);
            var key = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(spki));
            require(Arrays.equals(spki, info.getEncoded(ASN1Encoding.DER))
                    && Arrays.equals(spki, key.getEncoded()), INVALID_SIGNATURE);
            return key;
        } catch (GeneralSecurityException | IOException | RuntimeException malformed) {
            throw new DeviceDenied(INVALID_SIGNATURE);
        }
    }

    public static void verify(PublicKey key, byte[] message, String signature) {
        byte[] der = decode(signature, 72);
        try {
            // Require one canonical DER sequence and let the JCA provider verify the EC point and signature.
            require(Arrays.equals(der, ASN1Sequence.getInstance(der).getEncoded(ASN1Encoding.DER)), INVALID_SIGNATURE);
            var verifier = Signature.getInstance("SHA256withECDSA");
            verifier.initVerify(key);
            verifier.update(message);
            require(verifier.verify(der), INVALID_SIGNATURE);
        } catch (GeneralSecurityException | IOException | RuntimeException invalid) {
            throw new DeviceDenied(INVALID_SIGNATURE);
        }
    }
}
