package kz.chat.model;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/** Қарапайым хабар: жіберуші, мәтін және нөмір. */
public class Message {

    private final String sender;
    private final String text;
    private final long counter;

    public Message(String sender, String text, long counter) {
        if (sender == null || sender.isBlank()) {
            throw new IllegalArgumentException("Sender must not be empty");
        }
        if (text == null) {
            throw new IllegalArgumentException("Text must not be null");
        }
        if (counter < 0) {
            throw new IllegalArgumentException("Counter must not be negative");
        }

        this.sender = sender;
        this.text = text;
        this.counter = counter;
    }

    public String getSender() {
        return sender;
    }

    public String getText() {
        return text;
    }

    public long getCounter() {
        return counter;
    }

    /** Хабардың барлық өрістерін қол қоюға арналған байттарға айналдырады. */
    public byte[] toBytes() {
        byte[] senderBytes = sender.getBytes(StandardCharsets.UTF_8);
        byte[] textBytes = text.getBytes(StandardCharsets.UTF_8);

        ByteArrayOutputStream buffer = new ByteArrayOutputStream();

        try (DataOutputStream output = new DataOutputStream(buffer)) {
            // Алдымен жіберуші атының байт саны, содан кейін аты.
            output.writeInt(senderBytes.length);
            output.write(senderBytes);

            // Хабар нөмірі 8 байтпен жазылады.
            output.writeLong(counter);

            // Мәтіннің байт саны, содан кейін мәтіннің өзі.
            output.writeInt(textBytes.length);
            output.write(textBytes);

            output.flush();
            return buffer.toByteArray();
        } catch (IOException e) {
            // Жадыға жазғанда мұндай қате әдетте болмайды.
            throw new IllegalStateException("Cannot encode message", e);
        }
    }
}