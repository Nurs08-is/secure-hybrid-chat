package kz.chat.ui;

import javafx.geometry.*;
import javafx.scene.control.*;
import javafx.scene.input.KeyCode;
import javafx.scene.layout.*;
import kz.chat.room.MessageProof;
import kz.chat.room.RoomClient;
import java.security.GeneralSecurityException;

final class ProofPane {
    private ProofPane() {}

    static void open(StackPane host, RoomClient.Chat message, MessageProof proof) {
        if (host.getChildren().size() > 1) return;
        var overlay = new StackPane();
        overlay.getStyleClass().add("shade");
        overlay.setPadding(new Insets(12));
        var back = new Button("Чатқа қайту");
        back.getStyleClass().add("light");
        var title = label("Хабардың қорғанысы", "proof-title");
        var space = new Region();
        HBox.setHgrow(space, Priority.ALWAYS);
        var heading = new HBox(8, title, space, back);
        heading.setAlignment(Pos.CENTER_LEFT);
        var people = label(message.sender() + "   →   " + proof.recipient(), "proof-route");
        var plain = label(message.text(), "plain-text");
        plain.setWrapText(true);
        var cipher = new TextArea();
        cipher.setEditable(false);
        cipher.setWrapText(true);
        cipher.setPrefRowCount(2);
        cipher.getStyleClass().add("cipher");
        var bits = label("", "bits");
        var verdict = label("", "verdict");
        var change = new ToggleButton("Сынақ көшірмесінде 1 битті өзгерту");
        change.getStyleClass().add("proof-toggle");
        change.setMaxWidth(Double.MAX_VALUE);
        var content = new VBox(7, heading, people, label("Алушы ашқан мәтін", "proof-label"), plain,
                label("AES-GCM арқылы шифрланған дерек · Base64", "proof-label"), cipher,
                bits, change, verdict);
        content.getStyleClass().add("proof-card");
        var scroll = new ScrollPane(content);
        scroll.setFitToWidth(true);
        scroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        scroll.setMaxSize(520, 420);
        scroll.getStyleClass().add("proof-scroll");
        overlay.getChildren().add(scroll);
        var previous = host.getScene().getFocusOwner();
        var page = host.getChildren().getFirst();
        page.setDisable(true);
        Runnable close = () -> {
            host.getChildren().remove(overlay);
            page.setDisable(false);
            if (previous != null) previous.requestFocus();
        };
        back.setOnAction(e -> close.run());
        overlay.setOnKeyPressed(e -> { if (e.getCode() == KeyCode.ESCAPE) { close.run(); e.consume(); } });
        Runnable verify = () -> {
            try {
                var result = proof.inspect(change.isSelected());
                cipher.setText(result.ciphertext());
                String binary = String.format("%8s", Integer.toBinaryString(result.firstCipherByte())).replace(' ', '0');
                bits.setText("Шифрмәтіннің бірінші байты    " + binary);
                verdict.setText(result.valid() ? "✓  Қолтаңба расталды" : "×  Өзгеріс анықталды. Қолтаңба жарамсыз.");
                verdict.getStyleClass().removeAll("pass", "fail");
                verdict.getStyleClass().add(result.valid() ? "pass" : "fail");
                change.setText(change.isSelected() ? "Түпнұсқаны қайта тексеру" : "Сынақ көшірмесінде 1 битті өзгерту");
            } catch (GeneralSecurityException ex) {
                verdict.setText("Тексеру орындалмады.");
            }
        };
        change.setOnAction(e -> verify.run());
        verify.run();
        host.getChildren().add(overlay);
        back.requestFocus();
    }

    private static Label label(String text, String style) {
        var label = new Label(text);
        label.getStyleClass().add(style);
        return label;
    }
}
