package dev.portfolio.hsm;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

final class KeyEncryptionService {
    private static final int IV_BYTES = 12;
    private static final SecureRandom RANDOM = new SecureRandom();
    private final SecretKey kek;

    KeyEncryptionService(SecretKey kek) {
        this.kek = kek;
    }

    byte[] encrypt(byte[] plaintext, byte[] aad) throws GeneralSecurityException {
        byte[] iv = new byte[IV_BYTES];
        RANDOM.nextBytes(iv);
        Cipher cipher = cipher(Cipher.ENCRYPT_MODE, iv, aad);
        byte[] result = Arrays.copyOf(iv, IV_BYTES + cipher.getOutputSize(plaintext.length));
        cipher.doFinal(plaintext, 0, plaintext.length, result, IV_BYTES);
        return result;
    }

    byte[] decrypt(byte[] wrapped, byte[] aad) throws GeneralSecurityException {
        if (wrapped.length < IV_BYTES + 16) {
            throw new GeneralSecurityException();
        }
        Cipher cipher = cipher(Cipher.DECRYPT_MODE, Arrays.copyOf(wrapped, IV_BYTES), aad);
        return cipher.doFinal(wrapped, IV_BYTES, wrapped.length - IV_BYTES);
    }

    private Cipher cipher(int mode, byte[] iv, byte[] aad) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, kek, new GCMParameterSpec(128, iv));
        cipher.updateAAD(aad);
        return cipher;
    }
}
