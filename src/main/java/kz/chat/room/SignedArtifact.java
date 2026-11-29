package kz.chat.room;

import java.io.*;
import java.security.*;
import java.time.Instant;
import java.util.HexFormat;

/** Portable content signature, separate from the encrypted transport signature. */
public record SignedArtifact(String kind, String name, String author, String time, byte[] content, byte[] signature) {
    public static final int MAX_BYTES = 12 * 1024;
    static final String PREFIX = "\u0000QCHAT-SIGNED1:";
    public SignedArtifact {
        content = content.clone(); signature = signature.clone();
        if (!kind.equals("NOTE") && !kind.equals("FILE")) throw new IllegalArgumentException("Түрі жарамсыз.");
        if (name.isBlank() || name.length() > 180 || name.contains("/") || name.contains("\\") || name.chars().anyMatch(Character::isISOControl)) throw new IllegalArgumentException("Атауы жарамсыз.");
        if (content.length == 0 || content.length > MAX_BYTES) throw new IllegalArgumentException("Дерек 1–12 КБ болсын.");
        Profiles.name(author); Instant.parse(time);
    }
    @Override public byte[] content() { return content.clone(); }
    @Override public byte[] signature() { return signature.clone(); }
    static SignedArtifact sign(String kind, String name, String author, byte[] content, PrivateKey key) throws Exception {
        var a = new SignedArtifact(kind,name,author,Instant.now().toString(),content,new byte[0]);
        return new SignedArtifact(kind,name,author,a.time,content,Letter.SIGN.sign(a.canonical(content),key));
    }
    private byte[] canonical(byte[] bytes) throws IOException {
        var buffer = new ByteArrayOutputStream();
        try(var out = new DataOutputStream(buffer)) { out.writeUTF("QCHAT-SIGNED1"); out.writeUTF(kind); out.writeUTF(name); out.writeUTF(author); out.writeUTF(time); out.writeInt(bytes.length); out.write(bytes); }
        return buffer.toByteArray();
    }
    public boolean verify(byte[] candidate, PublicKey key) throws Exception {
        if (candidate.length > MAX_BYTES) return false;
        return Letter.SIGN.verify(canonical(candidate), signature, key);
    }
    public String sha256() throws GeneralSecurityException { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(content)); }
    String wire() { return PREFIX + String.join(" ", kind, Letter.encode(Letter.bytes(name)), author, time, Letter.encode(content), Letter.encode(signature)); }
    static SignedArtifact parse(String wire) {
        String[] f = wire.substring(PREFIX.length()).split(" ", -1);
        if(f.length != 6) throw new IllegalArgumentException("Қол қойылған дерек пішімі қате.");
        return new SignedArtifact(f[0],new String(Letter.decode(f[1]),java.nio.charset.StandardCharsets.UTF_8),f[2],f[3],Letter.decode(f[4]),Letter.decode(f[5]));
    }
}
