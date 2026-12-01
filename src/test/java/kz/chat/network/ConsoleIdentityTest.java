package kz.chat.network;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.net.*;
import java.nio.file.*;
import java.security.GeneralSecurityException;
import java.util.concurrent.*;
import static org.junit.jupiter.api.Assertions.*;

class ConsoleIdentityTest {
    @TempDir Path dir;
    @Test void restartRetainsKeyAndRejectsUnexpectedPin() throws Exception {
        var first = ConsoleIdentity.load(dir);
        assertEquals(first.getPublic(), ConsoleIdentity.load(dir).getPublic());
        var other = ConsoleIdentity.load(dir.resolve("another"));
        Files.write(dir.resolve("server.pub"), other.getPublic().getEncoded());
        assertThrows(GeneralSecurityException.class, () -> ConsoleIdentity.load(dir));
    }
    @Test void consoleClientRejectsOtherServer() throws Exception {
        ConsoleIdentity.load(dir);
        Server other = new Server(dir.resolve("another"));
        try (var listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
             var workers = Executors.newVirtualThreadPerTaskExecutor()) {
            listener.setSoTimeout(5000);
            var done = workers.submit(() -> {
                try { other.handleClient(listener.accept()); } catch (java.io.EOFException expected) {}
                return null;
            });
            var client = new Client(dir.resolve("server.pub"));
            assertThrows(GeneralSecurityException.class, () -> client.ping(listener.getInetAddress().getHostAddress(), listener.getLocalPort()));
            done.get(6,TimeUnit.SECONDS);
        }
    }
}
