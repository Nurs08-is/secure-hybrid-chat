package kz.chat.room;

import kz.chat.exception.ReplayAttackException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.io.*;
import java.nio.file.*;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.*;

class FairReviewTest {
    @TempDir Path dir;
    @Test void kazakhProfileUsesAsciiPathAndStoresName() throws Exception {
        var p = new Profiles(dir);
        var pw = "test-pass".toCharArray();
        p.register("Әсел", pw);
        var id = dir.resolve(Profiles.fileStem("Әсел") + ".profile");
        assertTrue(id.getFileName().toString().matches("[a-f0-9]{64}\\.profile"));
        try (var in = new DataInputStream(Files.newInputStream(id))) {
            assertEquals("QCHAT-ID-2", in.readUTF());
            assertEquals("әсел", in.readUTF());
        }
        assertEquals(p.publicKey("Әсел"), p.unlock("Әсел", pw).getPublic());
    }
    @Test void existingV1ProfileCanStillOpenAndCannotBeRegisteredAgain() throws Exception {
        var p = new Profiles(dir);
        var pw = "test-pass".toCharArray();
        p.register("Нұрс", pw);
        var id = dir.resolve(Profiles.fileStem("Нұрс") + ".profile");
        Path legacy = Path.of(java.net.URI.create(dir.toUri().toASCIIString() +
                java.net.URLEncoder.encode("нұрс", java.nio.charset.StandardCharsets.UTF_8) + ".profile"));
        try (var in = new DataInputStream(Files.newInputStream(id));
             var out = new DataOutputStream(Files.newOutputStream(legacy))) {
            in.readUTF(); in.readUTF();
            out.writeUTF("QCHAT-ID-1");
            in.transferTo(out);
        }
        Files.delete(id);
        assertEquals(p.publicKey("Нұрс"),p.unlock("Нұрс",pw).getPublic());
        assertThrows(IOException.class, () -> p.register("Нұрс",pw));
    }
    @Test void signedEnvelopeHasAnExpiryAndIsBoundToCurrentInbox() throws Exception {
        var a = Letter.CRYPTO.generateRsaKeyPair();
        var b = Letter.CRYPTO.generateRsaKeyPair();
        String inbox = UUID.randomUUID().toString();
        var sent = Letter.seal("nurs", "asel", UUID.randomUUID().toString(), inbox, 1, "Сәлем", a.getPrivate(), b.getPublic());
        var msg = Letter.parse(sent.wire());
        msg.verify(a.getPublic());
        msg.checkDelivery(inbox, 0, msg.sentAt() + 300_000);
        assertThrows(ReplayAttackException.class, () -> msg.checkDelivery(inbox, 0, msg.sentAt() + 300_001));
        assertThrows(ReplayAttackException.class, () -> msg.checkDelivery(inbox, 0, msg.sentAt() - 30_001));
        assertThrows(ReplayAttackException.class, () -> msg.checkDelivery(UUID.randomUUID().toString(), 0, msg.sentAt()));
        assertThrows(ReplayAttackException.class, () -> msg.checkDelivery(inbox, 1, msg.sentAt()));
        var freshened = Letter.parse(msg.wire().replace(" " + msg.sentAt() + " ", " " + (msg.sentAt()+1) + " "));
        assertThrows(java.security.SignatureException.class, () -> freshened.verify(a.getPublic()));
    }
}
