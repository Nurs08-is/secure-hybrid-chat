package kz.chat.room;

import kz.chat.network.SecureSession;
import java.io.*;
import java.net.*;
import java.security.*;
import java.util.*;

public final class RoomClient implements AutoCloseable {
    public sealed interface Event permits Users, Chat, Notice {}
    public record Users(List<String> names) implements Event {}
    public record Chat(String sender, String text) implements Event {}
    public record Notice(String text) implements Event {}

    private final Socket socket;
    private final Profiles profiles;
    private final KeyPair keys;
    private final String user;
    private final SecureSession channel;
    private final String session;
    public record LoginReceipt(String challenge, String signature, String publicFingerprint) {}
    private final LoginReceipt receipt;
    public LoginReceipt loginReceipt() { return receipt; }
    private volatile List<String> users = List.of();
    private final Map<String, Long> lastReceived = new HashMap<>();
    private long counter;

    public RoomClient(Profiles profiles, String input, KeyPair keys, int port, PublicKey server) throws Exception {
        this.profiles = profiles;
        this.keys = keys;
        this.user = Profiles.name(input);
        socket = new Socket();
        try {
            socket.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 4000);
            socket.setSoTimeout(15_000);
            channel = SecureSession.forClient(socket, Letter.CRYPTO, server);
            String hello = channel.receive();
            if (!hello.startsWith("CHALLENGE ")) throw new IOException("Сервер жауабы қате.");
            session = UUID.fromString(hello.substring(10)).toString();
            byte[] proof = Letter.SIGN.sign(Letter.bytes("LOGIN1 " + session + " " + user), keys.getPrivate());
            channel.send("AUTH " + user + " " + Letter.encode(proof));
            String status = channel.receive();
            if (!status.equals("OK")) throw new IOException(status.replaceFirst("^ERROR ", ""));
            String fingerprint = HexFormat.ofDelimiter(":").withUpperCase().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(keys.getPublic().getEncoded()));
            receipt = new LoginReceipt(session, Letter.encode(proof), fingerprint);
            socket.setSoTimeout(0);
        } catch (Exception ex) { socket.close(); throw ex; }
    }

    private static final String DIRECT = "\u0000QCHAT-DIRECT:";

    public synchronized void send(String text) throws Exception {
        if (text.isBlank() || (text.startsWith(DIRECT) || text.startsWith(SignedArtifact.PREFIX)) || Letter.bytes(text).length > 4096) throw new IllegalArgumentException("Хабар 1–4096 байт болсын.");
        List<String> snapshot = users;
        if (snapshot.isEmpty()) throw new IOException("Қатысушылар тізімін күтіңіз.");
        for (String name : snapshot) {
            var letter = Letter.seal(user, name, session, ++counter, text, keys.getPrivate(), profiles.publicKey(name));
            channel.send(letter.wire());
        }
    }

    /** Send encrypted copies only to the selected online peer and this sender. */
    public synchronized void sendPrivate(String peer, String text) throws Exception {
        String target = Profiles.name(peer);
        if (target.equals(user) || !users.contains(target)) throw new IOException("Қолданушы онлайн емес.");
        if (text.isBlank() || text.startsWith(DIRECT) || text.startsWith(SignedArtifact.PREFIX) || Letter.bytes(text).length > 4096) throw new IllegalArgumentException("Хабар 1–4096 байт болсын.");
        String payload = DIRECT + target + "\n" + text;
        for (String recipient : List.of(target, user)) {
            var letter = Letter.seal(user, recipient, session, ++counter, payload, keys.getPrivate(), profiles.publicKey(recipient));
            channel.send(letter.wire());
        }
    }

    public synchronized void sendSigned(String peer, String kind, String name, byte[] bytes) throws Exception {
        var artifact = SignedArtifact.sign(kind, name, user, bytes, keys.getPrivate());
        String payload = artifact.wire();
        List<String> recipients = users;
        if (recipients.isEmpty()) throw new IOException("Қатысушылар тізімін күтіңіз.");
        if (peer != null && !peer.isEmpty()) {
            String target = Profiles.name(peer);
            if (target.equals(user) || !users.contains(target)) throw new IOException("Қолданушы онлайн емес.");
            recipients = List.of(target,user); payload = DIRECT + target + "\n" + payload;
        }
        for(String recipient : recipients) channel.send(Letter.seal(user, recipient, session, ++counter, payload, keys.getPrivate(), profiles.publicKey(recipient)).wire());
    }

    /** Called by one background reader. Only verified, successfully opened messages reach the UI. */
    public Event read() throws Exception { return readDelivery().event(); }

    public record Delivery(Event event, MessageProof proof, String privatePeer, SignedArtifact artifact) {
        public Delivery(Event event, MessageProof proof) { this(event, proof, null, null); }
        public Delivery(Event event, MessageProof proof, String peer) { this(event, proof, peer, null); }
    }

    public Delivery readDelivery() throws Exception {
        String frame = channel.receive();
        if (frame.startsWith("USERS ")) {
            users = List.copyOf(Arrays.asList(frame.substring(6).split(" ")));
            return new Delivery(new Users(users), null);
        }
        if (frame.startsWith("NOTICE ")) return new Delivery(new Notice(frame.substring(7)), null);
        var letter = Letter.parse(frame);
        String source = letter.sender() + "/" + letter.session();
        if (!letter.recipient().equals(user))
            throw new SignatureException("Басқа алушыға арналған хабар.");
        ReplayGuard.requireFresh(letter.sequence(), lastReceived.getOrDefault(source, 0L));
        PublicKey author = profiles.publicKey(letter.sender());
        String text = letter.open(keys.getPrivate(), author);
        String peer = null;
        if (text.startsWith(DIRECT)) {
            int end = text.indexOf('\n', DIRECT.length());
            if (end < 0) throw new SignatureException("Жеке хабар пішімі қате.");
            String target = Profiles.name(text.substring(DIRECT.length(), end));
            if (!letter.sender().equals(user) && !target.equals(user))
                throw new SignatureException("Жеке хабар басқа алушыға арналған.");
            peer = letter.sender().equals(user) ? target : letter.sender();
            text = text.substring(end + 1);
        }
        SignedArtifact artifact = null;
        if (text.startsWith(SignedArtifact.PREFIX)) {
            artifact = SignedArtifact.parse(text);
            if (!artifact.author().equals(letter.sender()) || !artifact.verify(artifact.content(), author)) throw new SignatureException("Құжат қолтаңбасы жарамсыз.");
            text = artifact.kind().equals("NOTE") ? new String(artifact.content(), java.nio.charset.StandardCharsets.UTF_8) : "Қол қойылған файл: " + artifact.name();
        }
        lastReceived.put(source, letter.sequence());
        return new Delivery(new Chat(letter.sender(), text), new MessageProof(letter, author), peer, artifact);
    }

    public void close() throws IOException { socket.close(); }
}
