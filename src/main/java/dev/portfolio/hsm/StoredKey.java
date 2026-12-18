package dev.portfolio.hsm;

record StoredKey(KeyInfo info, byte[] publicKey, byte[] encryptedPrivateKey) {
    StoredKey retire(KeyInfo.Status status) {
        return new StoredKey(info.withStatus(status), publicKey, null);
    }
}
