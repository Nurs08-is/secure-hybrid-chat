package kz.chat.room;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.Path;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

@Timeout(40)
class PrivateChatTest {
    @Test void privateChatIsOnlyDeliveredToItsTwoParticipants(@TempDir Path dir) throws Exception {
        var p = new Profiles(dir); var password = "demo-test-only".toCharArray();
        for (String name : List.of("nurs", "anel", "aliya")) p.register(name, password);
        try (var s = new RoomServer(p, 0);
             var a = new RoomClient(p, "nurs", p.unlock("nurs", password), s.port(), s.publicKey());
             var b = new RoomClient(p, "anel", p.unlock("anel", password), s.port(), s.publicKey());
             var c = new RoomClient(p, "aliya", p.unlock("aliya", password), s.port(), s.publicKey())) {
            for (var client : List.of(a,b,c)) while (!(client.read() instanceof RoomClient.Users u && u.names().size() == 3)) { }
            a.sendPrivate("anel", "Жеке хабар");
            var own = a.readDelivery(); var received = b.readDelivery();
            assertEquals("anel", own.privatePeer()); assertEquals("nurs", received.privatePeer());
            assertEquals(new RoomClient.Chat("nurs", "Жеке хабар"), received.event());
            assertTrue(received.proof().inspect(false).valid()); assertFalse(received.proof().inspect(true).valid());
            b.sendPrivate("nurs", "Жауап"); assertEquals("anel", a.readDelivery().privatePeer()); b.readDelivery();
            a.send("Ортақ хабар");
            assertEquals(new RoomClient.Chat("nurs", "Ортақ хабар"), c.read());
            assertNull(a.readDelivery().privatePeer()); assertNull(b.readDelivery().privatePeer());
        }
    }
}
