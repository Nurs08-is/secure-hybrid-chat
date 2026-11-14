package kz.chat.model;

import kz.chat.crypto.CryptoService;
import kz.chat.crypto.SignatureService;
import org.junit.jupiter.api.Test;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class MessageSigningTest {

    private final CryptoService crypto = new CryptoService();
    private final SignatureService signatures = new SignatureService();

    @Test
    void differentMessagesHaveDifferentBytes() {
        Message first = new Message("Alice", "2|Salem", 1);
        Message second = new Message("Alice|1", "Salem", 2);

        assertFalse(Arrays.equals(first.toBytes(), second.toBytes()));
    }

    @Test
    void originalSignedMessageIsAccepted() throws GeneralSecurityException {
        KeyPair keys = crypto.generateRsaKeyPair();
        Message original = new Message("Alice", "Salem, Bob!", 1);

        byte[] signature = signatures.sign(
                original.toBytes(), keys.getPrivate()
        );

        SignedMessage signed = new SignedMessage(
                original.getSender(),
                original.getText(),
                original.getCounter(),
                signature
        );

        assertTrue(signatures.verify(
                signed.toBytes(),
                signed.getSignature(),
                keys.getPublic()
        ));
    }

    @Test
    void changingAnyFieldInvalidatesSignature() throws GeneralSecurityException {
        KeyPair keys = crypto.generateRsaKeyPair();
        Message original = new Message("Alice", "Salem", 1);

        byte[] signature = signatures.sign(
                original.toBytes(), keys.getPrivate()
        );

        Message changedSender = new Message("Mallory", "Salem", 1);
        Message changedText = new Message("Alice", "Changed", 1);
        Message changedCounter = new Message("Alice", "Salem", 2);

        assertFalse(signatures.verify(
                changedSender.toBytes(), signature, keys.getPublic()
        ));

        assertFalse(signatures.verify(
                changedText.toBytes(), signature, keys.getPublic()
        ));

        assertFalse(signatures.verify(
                changedCounter.toBytes(), signature, keys.getPublic()
        ));
    }
}