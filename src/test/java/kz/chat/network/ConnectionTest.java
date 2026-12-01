package kz.chat.network;

import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;

class ConnectionTest {
    @org.junit.jupiter.api.io.TempDir java.nio.file.Path dir;

    @Test
    void clientReceivesPong() throws Exception {
        Server server = new Server(dir);
        // 0 — операциялық жүйе бос портты өзі таңдайды.
        try (ServerSocket listener = new ServerSocket(
                0, 50, InetAddress.getLoopbackAddress())) {

            listener.setSoTimeout(5000);
            ExecutorService executor = Executors.newSingleThreadExecutor();

            try {
                // Сервер клиентті бөлек ағында күтеді.
                Future<Void> serverTask = executor.submit(() -> {
                    server.handleClient(listener.accept());
                    return null;
                });

                String host = InetAddress.getLoopbackAddress().getHostAddress();
                String response = new Client(dir.resolve("server.pub")).ping(
                        host, listener.getLocalPort()
                );

                assertEquals("PONG", response);

                // Серверде қате болса, тестке де жеткізеді.
                serverTask.get(5, TimeUnit.SECONDS);
            } finally {
                executor.shutdownNow();
            }
        }
    }
}