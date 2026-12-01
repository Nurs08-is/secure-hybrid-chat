package kz.chat.room;

import java.security.GeneralSecurityException;
import java.security.PublicKey;

/** Captures the actual envelope and the sender key used when it was received. */
public final class MessageProof {
    private final Letter original;
    private final PublicKey author;

    MessageProof(Letter original, PublicKey author) {
        this.original = original;
        this.author = author;
    }

    public String recipient() { return original.recipient(); }
    public String wrappedKey() { return original.wrapped(); }
    public String signature() { return original.signature(); }

    public record Inspection(String ciphertext, int firstCipherByte, boolean valid) {}

    public Inspection inspect(boolean changeOneBit) throws GeneralSecurityException {
        byte[] encrypted = Letter.decode(original.ciphertext());
        // The 12-byte GCM IV is followed by the ciphertext and authentication tag.
        int offset = 12;
        if (changeOneBit) encrypted[offset] ^= 1;
        String encoded = Letter.encode(encrypted);
        var copy = new Letter(original.sender(), original.recipient(), original.session(),
                original.destinationSession(), original.sentAt(), original.sequence(), original.wrapped(), encoded, original.signature());
        boolean valid = Letter.SIGN.verify(Letter.bytes(copy.body()), Letter.decode(copy.signature()), author);
        return new Inspection(encoded, Byte.toUnsignedInt(encrypted[offset]), valid);
    }
}
