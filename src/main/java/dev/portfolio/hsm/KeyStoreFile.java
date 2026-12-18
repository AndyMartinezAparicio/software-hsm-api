package dev.portfolio.hsm;

import com.fasterxml.jackson.databind.ObjectMapper;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.io.IOException;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PKCS12Attribute;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Set;

import static java.nio.file.StandardCopyOption.ATOMIC_MOVE;
import static java.nio.file.StandardCopyOption.REPLACE_EXISTING;
import static java.nio.file.StandardOpenOption.CREATE;
import static java.nio.file.StandardOpenOption.READ;
import static java.nio.file.StandardOpenOption.WRITE;

final class KeyStoreFile implements AutoCloseable {
    // UUID-derived OID for the versioned key catalogue attached to the KEK.
    private static final String CATALOGUE = "2.25.249742612076681035110007169306773600321";
    private static final ObjectMapper JSON = new ObjectMapper();
    private final Path file;
    private final char[] password;
    private final FileChannel lockChannel;
    private final SecretKey kek;
    private List<StoredKey> keys;

    KeyStoreFile(Path path, String password) throws IOException, GeneralSecurityException {
        if (password.length() < 16 || !password.matches("[ -~]+") || password.isBlank()) {
            throw new IllegalStateException("Use a random ASCII keystore password of at least 16 characters");
        }
        this.password = password.toCharArray();
        file = path.toAbsolutePath();
        Files.createDirectories(file.getParent());
        lockChannel = FileChannel.open(file.resolveSibling(file.getFileName() + ".lock"), CREATE, WRITE);
        try {
            // Closing the channel releases its exclusive lock, including on startup failure.
            if (!tryLock()) {
                throw new IOException("Keystore already in use");
            }
            if (Files.notExists(file)) {
                KeyGenerator generator = KeyGenerator.getInstance("AES");
                generator.init(256);
                kek = generator.generateKey();
                save(List.of());
            } else {
                KeyStore store = KeyStore.getInstance("PKCS12");
                try (var input = Files.newInputStream(file)) {
                    store.load(input, this.password);
                }
                var entry = (KeyStore.SecretKeyEntry) store.getEntry("kek",
                        new KeyStore.PasswordProtection(this.password));
                kek = entry.getSecretKey();
                String encoded = entry.getAttributes().stream()
                        .filter(attribute -> CATALOGUE.equals(attribute.getName()))
                        .findFirst().orElseThrow().getValue();
                keys = List.of(JSON.readValue(Base64.getDecoder().decode(encoded), StoredKey[].class));
            }
        } catch (IOException | GeneralSecurityException | RuntimeException failure) {
            lockChannel.close();
            throw failure;
        }
    }

    KeyEncryptionService encryption() {
        return new KeyEncryptionService(kek);
    }

    List<StoredKey> keys() {
        return keys;
    }

    void save(List<StoredKey> next) throws IOException, GeneralSecurityException {
        List<StoredKey> snapshot = List.copyOf(next);
        String encoded = Base64.getEncoder().encodeToString(JSON.writeValueAsBytes(snapshot));
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, password);
        var attribute = new PKCS12Attribute(CATALOGUE, encoded);
        store.setEntry("kek", new KeyStore.SecretKeyEntry(kek, Set.of(attribute)),
                new KeyStore.PasswordProtection(password));
        Path temp = Files.createTempFile(file.getParent(), "hsm-", ".tmp");
        try {
            try (var channel = FileChannel.open(temp, WRITE)) {
                store.store(Channels.newOutputStream(channel), password);
                // Flush to disk before the rename so a crash cannot leave an empty keystore.
                channel.force(true);
            }
            Files.move(temp, file, ATOMIC_MOVE, REPLACE_EXISTING);
            keys = snapshot;
            syncDirectory();
        } catch (IOException | GeneralSecurityException | RuntimeException failure) {
            Files.deleteIfExists(temp);
            throw failure;
        }
    }

    // A second opener in the same JVM gets an exception instead of null.
    private boolean tryLock() throws IOException {
        try {
            return lockChannel.tryLock() != null;
        } catch (OverlappingFileLockException alreadyLocked) {
            return false;
        }
    }

    // Persists the rename on POSIX systems. Windows cannot open directories and does not need it.
    private void syncDirectory() {
        try (var directory = FileChannel.open(file.getParent(), READ)) {
            directory.force(true);
        } catch (IOException unsupported) {
            // Best effort: the keystore itself is already on disk.
        }
    }

    @Override
    public void close() throws IOException {
        Arrays.fill(password, '\0');
        lockChannel.close();
    }
}
