package kz.chat.crypto;

import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;

import static org.junit.jupiter.api.Assertions.*;

class RsaOaepTest {

    private final CryptoService crypto = new CryptoService();

    @Test
    void restoredKeyCanDecryptMessage() throws GeneralSecurityException {
        KeyPair bob = crypto.generateRsaKeyPair();
        SecretKey originalKey = crypto.generateAesKey();

        // Alice AES кілтін Bob-қа жіберу үшін шифрлайды.
        byte[] encryptedKey = crypto.encryptAesKeyWithRsa(
                originalKey, bob.getPublic()
        );

        // Bob өзінің жабық кілтімен ашады.
        SecretKey restoredKey = crypto.decryptAesKeyWithRsa(
                encryptedKey, bob.getPrivate()
        );

        assertArrayEquals(originalKey.getEncoded(), restoredKey.getEncoded());

        // Қалпына келген кілт нақты хабарды аша алуы керек.
        byte[] message = "Salem, Bob!".getBytes(StandardCharsets.UTF_8);
        byte[] encryptedMessage = crypto.encryptAesGcm(message, originalKey);

        assertArrayEquals(
                message,
                crypto.decryptAesGcm(encryptedMessage, restoredKey)
        );
    }

    @Test
    void wrongPrivateKeyIsRejected() throws GeneralSecurityException {
        KeyPair bob = crypto.generateRsaKeyPair();
        KeyPair stranger = crypto.generateRsaKeyPair();
        SecretKey aesKey = crypto.generateAesKey();

        byte[] encryptedKey = crypto.encryptAesKeyWithRsa(
                aesKey, bob.getPublic()
        );

        assertThrows(GeneralSecurityException.class, () ->
                crypto.decryptAesKeyWithRsa(encryptedKey, stranger.getPrivate())
        );
    }

    @Test
    void truncatedEncryptedKeyIsRejected() throws GeneralSecurityException {
        KeyPair bob = crypto.generateRsaKeyPair();
        SecretKey aesKey = crypto.generateAesKey();

        byte[] encryptedKey = crypto.encryptAesKeyWithRsa(
                aesKey, bob.getPublic()
        );

        // Желіде дерек толық келмеген жағдайды тексереміз.
        byte[] truncatedKey = java.util.Arrays.copyOf(encryptedKey, 10);

        assertThrows(GeneralSecurityException.class, () ->
                crypto.decryptAesKeyWithRsa(truncatedKey, bob.getPrivate())
        );
    }
}
