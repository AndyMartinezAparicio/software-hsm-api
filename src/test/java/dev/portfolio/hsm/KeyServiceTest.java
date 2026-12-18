package dev.portfolio.hsm;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import javax.crypto.AEADBadTagException;
import javax.crypto.KeyGenerator;
import java.io.IOException;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class KeyServiceTest {
    @TempDir Path directory;
    private final String password = UUID.randomUUID().toString();

    @Test
    void gcmRejectsTamperedDataAndWrongContext() throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        var crypto = new KeyEncryptionService(generator.generateKey());
        byte[] plaintext = {1, 2, 3};
        byte[] aad = {4};
        byte[] encrypted = crypto.encrypt(plaintext, aad);
        assertArrayEquals(plaintext, crypto.decrypt(encrypted, aad));
        assertFalse(java.util.Arrays.equals(encrypted, crypto.encrypt(plaintext, aad)));
        assertThrows(AEADBadTagException.class, () -> crypto.decrypt(encrypted, new byte[]{5}));
        encrypted[12] ^= 1;
        assertThrows(AEADBadTagException.class, () -> crypto.decrypt(encrypted, aad));
    }

    @ParameterizedTest
    @CsvSource({"RSA,3072,256", "RSA,4096,512", "RSA,3072,384", "EC,256,256", "EC,384,384"})
    void signaturesSurviveRestartAndMatchJca(String family, int size, int bits) throws Exception {
        String path = directory.resolve("test.p12").toString();
        String algorithm = "SHA" + bits + "with" + (family.equals("EC") ? "ECDSA" : "RSA");
        byte[] message = {1, 2, 3};
        byte[] hash = MessageDigest.getInstance("SHA-" + bits).digest(message);
        UUID id;
        try (var keys = new KeyService(path, password)) {
            id = keys.create("demo", family, size).id();
        }
        assertThrows(IOException.class, () -> new KeyService(path, UUID.randomUUID().toString()));
        try (var keys = new KeyService(path, password)) {
            byte[] signature = keys.sign(id, algorithm, hash);
            var verifier = Signature.getInstance(algorithm);
            verifier.initVerify(KeyFactory.getInstance(family)
                    .generatePublic(new X509EncodedKeySpec(keys.find(id).publicKey())));
            verifier.update(message);
            assertTrue(verifier.verify(signature));
            assertTrue(keys.verify(id, algorithm, hash, signature));
            hash[0] ^= 1;
            assertFalse(keys.verify(id, algorithm, hash, signature));
        }
    }

    @Test
    void rotationRetainsVerificationAndDestructionPersists() throws Exception {
        String path = directory.resolve("test.p12").toString();
        String algorithm = "SHA256withECDSA";
        byte[] hash = new byte[32];
        UUID id;
        try (var keys = new KeyService(path, password)) {
            assertThrows(IllegalArgumentException.class, () -> keys.create("weak", "RSA", 2048));
            id = keys.create("demo", "EC", 256).id();
            assertThrows(KeyService.Conflict.class, () -> keys.create("demo", "EC", 256));
            assertThrows(IllegalArgumentException.class, () -> keys.sign(id, "SHA256withRSA", hash));
            byte[] signature = keys.sign(id, algorithm, hash);
            KeyInfo next = keys.rotate(id);
            assertEquals(2, next.version());
            assertEquals(next, keys.byAlias("demo"));
            assertNull(keys.find(id).encryptedPrivateKey());
            assertThrows(KeyService.Conflict.class, () -> keys.sign(id, algorithm, hash));
            assertTrue(keys.verify(id, algorithm, hash, signature));
            assertFalse(keys.verify(next.id(), algorithm, hash, signature));
            keys.destroy(id);
        }
        try (var keys = new KeyService(path, password)) {
            assertEquals(KeyInfo.Status.DESTROYED, keys.find(id).info().status());
            assertThrows(KeyService.Conflict.class, () -> keys.verify(id, algorithm, hash, new byte[0]));
            assertEquals(2, keys.byAlias("demo").version());
        }
    }

    @Test
    void secondInstanceCannotOpenLockedStore() throws Exception {
        String path = directory.resolve("test.p12").toString();
        try (var keys = new KeyService(path, password)) {
            keys.create("demo", "EC", 256);
            var failure = assertThrows(IOException.class, () -> new KeyService(path, password));
            assertEquals("Keystore already in use", failure.getMessage());
            assertEquals(1, keys.list().size());
        }
        try (var keys = new KeyService(path, password)) {
            assertEquals(1, keys.list().size());
        }
    }
}
