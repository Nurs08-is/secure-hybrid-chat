package kz.chat.network;

import kz.chat.crypto.CryptoService;
import javax.crypto.SecretKey;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/** Бір сокетке ортақ AES кілті. Сокетті оны ашқан жақ жабады. */
public final class SecureSession {
    // writeUTF шегіне IV, GCM tag және Base64 көлемін қосып есептедік.
    static final int MAX_TEXT_BYTES = 48_000;
    private final CryptoService crypto;
    private final DataInputStream input;
    private final DataOutputStream output;
    private final SecretKey key;

    private SecureSession(CryptoService crypto, DataInputStream input,
                          DataOutputStream output, SecretKey key) {
        this.crypto = crypto;
        this.input = input;
        this.output = output;
        this.key = key;
    }

    static SecureSession forClient(Socket socket, CryptoService crypto)
            throws IOException, GeneralSecurityException {
        return forClient(socket, crypto, null);
    }

    public static SecureSession forClient(Socket socket, CryptoService crypto, PublicKey trustedKey)
            throws IOException, GeneralSecurityException {
        DataInputStream input = new DataInputStream(socket.getInputStream());
        DataOutputStream output = new DataOutputStream(socket.getOutputStream());
        PublicKey serverKey = KeyFactory.getInstance("RSA")
                .generatePublic(new X509EncodedKeySpec(readBytes(input)));
        if (trustedKey != null) requireTrustedKey(trustedKey, serverKey);
        SecretKey key = crypto.generateAesKey();
        writeBytes(output, crypto.encryptAesKeyWithRsa(key, serverKey));
        return new SecureSession(crypto, input, output, key);
    }

    public static void requireTrustedKey(PublicKey expected, PublicKey received) throws GeneralSecurityException {
        if (expected == null || !expected.equals(received))
            throw new GeneralSecurityException("Сервер кілті сәйкес келмейді.");
    }

    public static SecureSession forServer(Socket socket, CryptoService crypto, KeyPair keys)
            throws IOException, GeneralSecurityException {
        DataInputStream input = new DataInputStream(socket.getInputStream());
        DataOutputStream output = new DataOutputStream(socket.getOutputStream());
        writeBytes(output, keys.getPublic().getEncoded());
        SecretKey key = crypto.decryptAesKeyWithRsa(readBytes(input), keys.getPrivate());
        return new SecureSession(crypto, input, output, key);
    }

    public synchronized void send(String text) throws IOException, GeneralSecurityException {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_TEXT_BYTES) {
            throw new IOException("Habar tym uzyn");
        }
        // CryptoService әр жолы жаңа IV жасап, мәтінді AES-GCM арқылы шифрлайды.
        writeBytes(output, crypto.encryptAesGcm(bytes, key));
    }

    public String receive() throws IOException, GeneralSecurityException {
        byte[] plaintext = crypto.decryptAesGcm(readBytes(input), key);
        return new String(plaintext, StandardCharsets.UTF_8);
    }

    private static void writeBytes(DataOutputStream output, byte[] bytes) throws IOException {
        output.writeUTF(Base64.getEncoder().encodeToString(bytes));
        output.flush();
    }

    private static byte[] readBytes(DataInputStream input) throws IOException {
        try {
            return Base64.getDecoder().decode(input.readUTF());
        } catch (IllegalArgumentException e) {
            throw new IOException("Base64 deregi kate", e);
        }
    }
}
