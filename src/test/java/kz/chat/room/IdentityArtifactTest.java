package kz.chat.room;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.Path;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

@Timeout(30)
class IdentityArtifactTest {
    @TempDir Path dir;
    private final char[] pw = "test-pass".toCharArray();

    @Test void externalKeyRequired() throws Exception {
        var p = new Profiles(dir.resolve("profiles"));
        var key = dir.resolve("nurs.qkey");
        p.registerExternal("nurs", pw, key);
        assertEquals(p.publicKey("nurs"), p.unlockFile("nurs", key, pw).getPublic());
        assertThrows(Exception.class, () -> p.unlockFile("nurs", null, pw));
        assertThrows(Exception.class, () -> p.unlock("nurs", pw));
        assertThrows(Exception.class, () -> p.unlockFile("nurs", key, "wrong".toCharArray()));
    }
    @Test void anotherIdentityRejected() throws Exception {
        var p = new Profiles(dir.resolve("profiles"));
        var a = dir.resolve("nurs.qkey"); var b = dir.resolve("anel.qkey");
        p.registerExternal("nurs", pw, a); p.registerExternal("anel", pw, b);
        assertThrows(java.security.SignatureException.class, () -> p.unlockFile("nurs", b, pw));
    }
    @Test void legacyKeyCanBeExported() throws Exception {
        var p = new Profiles(dir.resolve("profiles")); p.register("nurs", pw);
        var key = dir.resolve("nurs.qkey"); p.exportKey("nurs", pw, key);
        assertEquals(p.publicKey("nurs"), p.unlockFile("nurs", key, pw).getPublic());
        assertThrows(Exception.class, () -> p.exportKey("nurs", pw, key));
    }
    @Test void signedDocumentAndNote() throws Exception {
        var p = new Profiles(dir.resolve("profiles"));
        for (var n : List.of("nurs", "anel", "aliya")) p.register(n, pw);
        try (var s = new RoomServer(p, 0);
             var a = new RoomClient(p,"nurs",p.unlock("nurs",pw),s.port(),s.publicKey());
             var b = new RoomClient(p,"anel",p.unlock("anel",pw),s.port(),s.publicKey());
             var c = new RoomClient(p,"aliya",p.unlock("aliya",pw),s.port(),s.publicKey())) {
            for (var client : List.of(a,b,c)) while (!(client.read() instanceof RoomClient.Users u && u.names().size()==3)) {}
            a.sendSigned("anel", "NOTE", "Important", new byte[]{1,2}); a.readDelivery();
            assertEquals("NOTE", b.readDelivery().artifact().kind());
            byte[] doc = new byte[SignedArtifact.MAX_BYTES]; new java.security.SecureRandom().nextBytes(doc);
            a.sendSigned("anel","FILE","demo.txt",doc); a.readDelivery();
            var d = b.readDelivery(); assertEquals("nurs",d.privatePeer()); var artifact = d.artifact();
            assertArrayEquals(doc,artifact.content()); assertTrue(artifact.verify(doc,p.publicKey("nurs")));
            byte[] altered=doc.clone(); altered[0]^=1;
            assertFalse(artifact.verify(altered,p.publicKey("nurs")));
            assertFalse(artifact.verify(doc,p.publicKey("anel")));
            assertThrows(IllegalArgumentException.class, () -> a.sendSigned("anel","FILE","large.txt",new byte[SignedArtifact.MAX_BYTES+1]));
            a.send("broadcast"); assertEquals(new RoomClient.Chat("nurs","broadcast"), c.read());
        }
    }
}
