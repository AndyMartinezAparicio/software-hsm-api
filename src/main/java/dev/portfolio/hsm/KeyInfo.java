package dev.portfolio.hsm;

import java.nio.charset.StandardCharsets;
import java.util.UUID;

public record KeyInfo(UUID id, String alias, String algorithm, int keySize, int version, Status status) {
    public enum Status { ACTIVE, REVOKED, DESTROYED }

    byte[] aad() {
        return (id + ":" + alias + ":" + algorithm + ":" + keySize + ":" + version)
                .getBytes(StandardCharsets.UTF_8);
    }

    KeyInfo withStatus(Status next) {
        return new KeyInfo(id, alias, algorithm, keySize, version, next);
    }
}
