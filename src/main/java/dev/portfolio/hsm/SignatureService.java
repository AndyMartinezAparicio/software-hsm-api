package dev.portfolio.hsm;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.HexFormat;

final class SignatureService {
    private final KeyEncryptionService encryption;

    SignatureService(KeyEncryptionService encryption) {
        this.encryption = encryption;
    }

    byte[] sign(StoredKey key, String algorithm, byte[] hash) throws GeneralSecurityException {
        byte[] input = signatureInput(key.info(), algorithm, hash);
        byte[] encoded = encryption.decrypt(key.encryptedPrivateKey(), key.info().aad());
        try {
            var privateKey = KeyFactory.getInstance(key.info().algorithm())
                    .generatePrivate(new PKCS8EncodedKeySpec(encoded));
            Signature signer = signature(key.info());
            signer.initSign(privateKey);
            signer.update(input);
            return signer.sign();
        } finally {
            Arrays.fill(encoded, (byte) 0);
        }
    }

    static boolean verify(StoredKey key, String algorithm, byte[] hash, byte[] signature)
            throws GeneralSecurityException {
        byte[] input = signatureInput(key.info(), algorithm, hash);
        if (signature == null || signature.length > 512) {
            throw new IllegalArgumentException();
        }
        var publicKey = KeyFactory.getInstance(key.info().algorithm())
                .generatePublic(new X509EncodedKeySpec(key.publicKey()));
        Signature verifier = signature(key.info());
        verifier.initVerify(publicKey);
        verifier.update(input);
        try {
            return verifier.verify(signature);
        } catch (SignatureException malformedSignature) {
            return false;
        }
    }

    private static Signature signature(KeyInfo info) throws GeneralSecurityException {
        return Signature.getInstance(info.algorithm().equals("EC") ? "NONEwithECDSA" : "NONEwithRSA");
    }

    // The client has already hashed the document. PKCS#1 v1.5 requires DER DigestInfo.
    private static byte[] signatureInput(KeyInfo info, String algorithm, byte[] hash) {
        if (hash == null || algorithm == null) {
            throw new IllegalArgumentException();
        }
        String family = info.algorithm().equals("EC") ? "ECDSA" : "RSA";
        if (!algorithm.equals("SHA" + hash.length * 8 + "with" + family)) {
            throw new IllegalArgumentException();
        }
        if (family.equals("ECDSA")) {
            if (hash.length != 32 && hash.length != 48) {
                throw new IllegalArgumentException();
            }
            return hash;
        }
        String prefix = switch (hash.length) {
            case 32 -> "3031300d060960864801650304020105000420";
            case 48 -> "3041300d060960864801650304020205000430";
            case 64 -> "3051300d060960864801650304020305000440";
            default -> throw new IllegalArgumentException();
        };
        byte[] header = HexFormat.of().parseHex(prefix);
        byte[] input = Arrays.copyOf(header, header.length + hash.length);
        System.arraycopy(hash, 0, input, header.length, hash.length);
        return input;
    }
}
