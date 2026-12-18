package dev.portfolio.hsm;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.UUID;

import static dev.portfolio.hsm.KeyInfo.Status.*;

@Service
class KeyService implements AutoCloseable {
    private final KeyStoreFile store;
    private final KeyEncryptionService encryption;
    private final SignatureService signatures;

    KeyService(@Value("${hsm.path:data/hsm.p12}") String path,
               @Value("${HSM_STORE_PASSWORD}") String password) throws IOException, GeneralSecurityException {
        store = new KeyStoreFile(Path.of(path), password);
        encryption = store.encryption();
        signatures = new SignatureService(encryption);
    }

    synchronized List<KeyInfo> list() {
        return store.keys().stream().map(StoredKey::info).toList();
    }

    synchronized KeyInfo byAlias(String alias) {
        return list().stream().filter(key -> key.alias().equals(alias) && key.status() == ACTIVE)
                .findFirst().orElseThrow();
    }

    synchronized StoredKey find(UUID id) {
        return store.keys().stream().filter(key -> key.info().id().equals(id))
                .findFirst().orElseThrow(NoSuchElementException::new);
    }

    synchronized KeyInfo create(String alias, String algorithm, int size)
            throws GeneralSecurityException, IOException {
        boolean rsa = "RSA".equals(algorithm) && (size == 3072 || size == 4096);
        boolean ec = "EC".equals(algorithm) && (size == 256 || size == 384);
        if ((!rsa && !ec) || alias == null || !alias.matches("[a-zA-Z0-9_-]{1,64}")) {
            throw new IllegalArgumentException();
        }
        if (list().stream().anyMatch(key -> key.alias().equals(alias))) {
            throw new Conflict();
        }
        return generate(new ArrayList<>(store.keys()), new KeyInfo(UUID.randomUUID(), alias,
                algorithm, size, 1, ACTIVE));
    }

    synchronized KeyInfo rotate(UUID id) throws GeneralSecurityException, IOException {
        StoredKey old = active(id);
        KeyInfo info = old.info();
        var next = new ArrayList<>(store.keys());
        next.set(next.indexOf(old), old.retire(REVOKED));
        return generate(next, new KeyInfo(UUID.randomUUID(), info.alias(), info.algorithm(),
                info.keySize(), info.version() + 1, ACTIVE));
    }

    private KeyInfo generate(List<StoredKey> next, KeyInfo info) throws GeneralSecurityException, IOException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(info.algorithm());
        if (info.algorithm().equals("EC")) {
            generator.initialize(new ECGenParameterSpec(info.keySize() == 256 ? "secp256r1" : "secp384r1"));
        } else {
            generator.initialize(info.keySize());
        }
        var pair = generator.generateKeyPair();
        byte[] encoded = pair.getPrivate().getEncoded();
        try {
            next.add(new StoredKey(info, pair.getPublic().getEncoded(), encryption.encrypt(encoded, info.aad())));
        } finally {
            Arrays.fill(encoded, (byte) 0);
        }
        store.save(next);
        return info;
    }

    synchronized void destroy(UUID id) throws GeneralSecurityException, IOException {
        StoredKey key = find(id);
        if (key.info().status() != DESTROYED) {
            var next = new ArrayList<>(store.keys());
            next.set(next.indexOf(key), key.retire(DESTROYED));
            store.save(next);
        }
    }

    synchronized byte[] sign(UUID id, String algorithm, byte[] hash) throws GeneralSecurityException {
        return signatures.sign(active(id), algorithm, hash);
    }

    synchronized boolean verify(UUID id, String algorithm, byte[] hash, byte[] signature)
            throws GeneralSecurityException {
        StoredKey key = find(id);
        if (key.info().status() == DESTROYED) {
            throw new Conflict();
        }
        return SignatureService.verify(key, algorithm, hash, signature);
    }

    private StoredKey active(UUID id) {
        StoredKey key = find(id);
        if (key.info().status() != ACTIVE) {
            throw new Conflict();
        }
        return key;
    }

    static final class Conflict extends RuntimeException {}

    @Override
    public synchronized void close() throws IOException {
        store.close();
    }
}
