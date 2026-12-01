package kz.chat.room;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.SignatureException;
import java.util.List;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.*;

@Timeout(30)
class PitchTest {
    @TempDir Path dir;
    private final char[] password = "demo-test-only".toCharArray();

    @Test void threeUsersExchangeVerifiedMessagesWithoutTakingTurns() throws Exception {
        var profiles = new Profiles(dir);
        for (String user : List.of("nurs","anel","aliya")) profiles.register(user, password);
        try (var server = new RoomServer(profiles, 0);
             var a = join(profiles, server, "nurs");
             var b = join(profiles, server, "anel");
             var c = join(profiles, server, "aliya")) {
            for (var client : List.of(a,b,c)) awaitCount(client, 3);
            a.send("Сәлем, бәріне!");
            for (var client : List.of(a,b,c)) assertEquals(new RoomClient.Chat("nurs", "Сәлем, бәріне!"), client.read());
            b.send("Қабылдадым");
            for (var client : List.of(a,b,c)) assertEquals(new RoomClient.Chat("anel", "Қабылдадым"), client.read());
            c.close();
            awaitCount(a, 2);
            awaitCount(b, 2);
            a.send("Байланыс бар");
            assertEquals(new RoomClient.Chat("nurs", "Байланыс бар"), b.read());
        }
    }

    @Test void duplicateRegistrationAndWrongPasswordAreRejected() throws Exception {
        var p = new Profiles(dir);
        p.register("Нұрс", password);
        var original = p.publicKey("нұрс");
        assertThrows(java.io.IOException.class, () -> p.register("НҰРС", password));
        assertThrows(java.io.IOException.class, () -> p.unlock("нұрс", "қате".toCharArray()));
        assertEquals(original, new Profiles(dir).unlock("нұрс", password).getPublic());
    }

    @Test void loginRequiresRegisteredSigningKeyAndPinnedServer() throws Exception {
        var p = new Profiles(dir);
        p.register("anel", password);
        var other = Letter.CRYPTO.generateRsaKeyPair();
        try (var server = new RoomServer(p, 0)) {
            assertThrows(Exception.class, () -> new RoomClient(p, "anel", other, server.port(), server.publicKey()));
            var correct = p.unlock("anel", password);
            assertThrows(java.security.GeneralSecurityException.class,
                    () -> new RoomClient(p, "anel", correct, server.port(), other.getPublic()));
            try (var real = join(p, server, "anel")) {
                awaitCount(real, 1);
                assertThrows(java.io.IOException.class, () -> join(p, server, "anel"));
            }
        }
    }

    @Test void onlyRecipientCanDecryptAndMetadataIsSigned() throws Exception {
        KeyPair a = Letter.CRYPTO.generateRsaKeyPair(), b = Letter.CRYPTO.generateRsaKeyPair();
        KeyPair relay = Letter.CRYPTO.generateRsaKeyPair();
        var msg = Letter.seal("nurs","anel", UUID.randomUUID().toString(), UUID.randomUUID().toString(), 1, "Сәлем!", a.getPrivate(), b.getPublic());
        var received = Letter.parse(msg.wire());
        assertFalse(msg.wire().contains("Сәлем!"));
        assertEquals("Сәлем!", received.open(b.getPrivate(), a.getPublic()));
        assertThrows(java.security.GeneralSecurityException.class, () -> received.open(relay.getPrivate(), a.getPublic()));
        var changed = Letter.parse(msg.wire().replace(" anel ", " aliya "));
        assertThrows(SignatureException.class, () -> changed.verify(a.getPublic()));
    }

    private RoomClient join(Profiles p, RoomServer s, String user) throws Exception {
        return new RoomClient(p, user, p.unlock(user, password), s.port(), s.publicKey());
    }
    private static void awaitCount(RoomClient c, int n) throws Exception {
        while (!(c.read() instanceof RoomClient.Users u && u.names().size() == n)) { }
    }
}
