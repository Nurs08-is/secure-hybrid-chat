package kz.chat.network;

import org.junit.jupiter.api.Test;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.io.StringReader;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.Timeout;

class ConsoleChatTest {
    @org.junit.jupiter.api.io.TempDir java.nio.file.Path dir;
    @Test
    @Timeout(15)
    void exchangesTwoRepliesOnOneConnection() throws Exception {
        // Бір сокетте екі рет хабарласамыз. PING мәтіні де кәдімгі хабар ретінде жетеді.
        var clientLog = new ByteArrayOutputStream();
        var serverLog = new ByteArrayOutputStream();
        Server server = new Server(dir);
        try (var listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
             var clientScreen = new PrintStream(clientLog, true, StandardCharsets.UTF_8);
             var serverScreen = new PrintStream(serverLog, true, StandardCharsets.UTF_8);
             var pool = Executors.newSingleThreadExecutor()) {
            listener.setSoTimeout(5000);
            Future<Void> peer = pool.submit(() -> {
                server.handleClient(listener.accept(), lines("Сәлем!\nСағат үште.\n"), serverScreen);
                return null;
            });
            new Client(dir.resolve("server.pub")).chat(listener.getInetAddress().getHostAddress(), listener.getLocalPort(),
                    lines("PING\nКездесу қашан?\n/exit\n"), clientScreen);
            peer.get(5, TimeUnit.SECONDS);
        }
        String clientText = clientLog.toString(StandardCharsets.UTF_8);
        String serverText = serverLog.toString(StandardCharsets.UTF_8);
        assertTrue(serverText.contains("Client> PING"));
        assertTrue(serverText.contains("Client> Кездесу қашан?"));
        assertTrue(clientText.contains("Server> Сәлем!"));
        assertTrue(clientText.contains("Server> Сағат үште."));
        assertTrue(serverText.contains("Chat ayaqtaldy."));
        assertTrue(clientText.contains("Chat ayaqtaldy."));
    }

    private static BufferedReader lines(String text) {
        return new BufferedReader(new StringReader(text));
    }
}
