package kz.chat.room;

import kz.chat.crypto.CryptoService;
import kz.chat.crypto.SignatureService;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.Base64;
import java.util.UUID;

/** One signed, end-to-end encrypted copy per recipient. Names cannot contain spaces. */
record Letter(String sender, String recipient, String session, String destinationSession, long sentAt, long sequence,
              String wrapped, String ciphertext, String signature) {
    static final CryptoService CRYPTO = new CryptoService();
    static final SignatureService SIGN = new SignatureService();

    static Letter seal(String sender, String recipient, String session, String destinationSession, long seq, String text,
                       PrivateKey signing, PublicKey receiving) throws Exception {
        var key = CRYPTO.generateAesKey();
        String wrapped = encode(CRYPTO.encryptAesKeyWithRsa(key, receiving));
        String cipher = encode(CRYPTO.encryptAesGcm(bytes(text), key));
        long sentAt = System.currentTimeMillis();
        var unsigned = new Letter(sender, recipient, session, destinationSession, sentAt, seq, wrapped, cipher, "");
        String signature = encode(SIGN.sign(bytes(unsigned.body()), signing));
        return new Letter(sender, recipient, session, destinationSession, sentAt, seq, wrapped, cipher, signature);
    }

    static Letter parse(String wire) throws IOException {
        var p = wire.split(" ", -1);
        if (p.length != 10 || !p[0].equals("MSG2")) throw new IOException("Хабар пішімі қате.");
        UUID.fromString(p[3]);
        UUID.fromString(p[4]);
        return new Letter(Profiles.name(p[1]), Profiles.name(p[2]), p[3], p[4], Long.parseLong(p[5]), Long.parseLong(p[6]), p[7], p[8], p[9]);
    }

    void verify(PublicKey key) throws Exception {
        if (!SIGN.verify(bytes(body()), decode(signature), key))
            throw new SignatureException("Хабардың қолтаңбасы жарамсыз.");
    }

    String open(PrivateKey key, PublicKey author) throws Exception {
        verify(author);
        var aes = CRYPTO.decryptAesKeyWithRsa(decode(wrapped), key);
        return new String(CRYPTO.decryptAesGcm(decode(ciphertext), aes), StandardCharsets.UTF_8);
    }

    void checkDelivery(String expectedSession, long previous, long now) throws kz.chat.exception.ReplayAttackException {
        if (!destinationSession.equals(expectedSession) || sequence <= previous
                || sentAt < now - 300_000 || sentAt > now + 30_000)
            throw new kz.chat.exception.ReplayAttackException("Ескірген, қайталанған немесе басқа сессияға арналған хабар.");
    }

    String body() { return String.join(" ", "MSG2", sender, recipient, session, destinationSession, Long.toString(sentAt), Long.toString(sequence), wrapped, ciphertext); }
    String wire() { return body() + " " + signature; }
    static byte[] bytes(String value) { return value.getBytes(StandardCharsets.UTF_8); }
    static byte[] decode(String value) { return Base64.getDecoder().decode(value); }
    static String encode(byte[] value) { return Base64.getEncoder().encodeToString(value); }
}
