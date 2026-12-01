package kz.chat.network;

import kz.chat.crypto.CryptoService;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.*;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.*;
import static java.nio.file.StandardOpenOption.*;

/** Server-owned provisioning. A client only reads an independently trusted public pin. */
final class ConsoleIdentity {
    static Path directory() {
        return Path.of(System.getProperty("user.home"), ".qauipsiz-chat", "console");
    }

    static PublicKey readPin(Path pin) throws IOException, GeneralSecurityException {
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(Files.readAllBytes(pin)));
    }

    static synchronized KeyPair load(Path dir) throws IOException, GeneralSecurityException {
        Files.createDirectories(dir);
        Path secret = dir.resolve("server.pk8"), pin = dir.resolve("server.pub");
        try (var channel = FileChannel.open(dir.resolve("setup.lock"), CREATE, WRITE);
             var lock = channel.lock()) {
            if (!Files.exists(secret)) {
                if (Files.exists(pin)) throw new IOException("Private server identity is missing.");
                publish(secret, new CryptoService().generateRsaKeyPair().getPrivate().getEncoded());
            }
            KeyFactory factory = KeyFactory.getInstance("RSA");
            var privateKey = (RSAPrivateCrtKey) factory.generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(secret)));
            var publicKey = factory.generatePublic(new RSAPublicKeySpec(privateKey.getModulus(), privateKey.getPublicExponent()));
            if (!Files.exists(pin)) publish(pin, publicKey.getEncoded());
            if (!publicKey.equals(readPin(pin))) throw new GeneralSecurityException("Server public pin mismatch.");
            return new KeyPair(publicKey, privateKey);
        }
    }

    private static void publish(Path file, byte[] data) throws IOException {
        Path temp = Files.createTempFile(file.getParent(), ".key-", ".tmp");
        try {
            if (Files.getFileStore(temp).supportsFileAttributeView("posix"))
                Files.setPosixFilePermissions(temp, PosixFilePermissions.fromString("rw-------"));
            Files.write(temp, data);
            try { Files.move(temp, file, StandardCopyOption.ATOMIC_MOVE); }
            catch (AtomicMoveNotSupportedException unsupported) { Files.move(temp, file); }
        } finally { Files.deleteIfExists(temp); }
    }

    private ConsoleIdentity() {}
}
