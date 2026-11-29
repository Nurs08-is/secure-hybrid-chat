package kz.chat.ui;

import javafx.application.*;
import javafx.geometry.*;
import javafx.scene.*;
import javafx.scene.control.*;
import javafx.scene.input.KeyCode;
import javafx.scene.layout.*;
import javafx.stage.Stage;
import kz.chat.room.*;
import java.io.IOException;
import java.nio.file.Path;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;

public final class ChatDesktop extends Application {
    private Profiles profiles;
    private RoomServer server;
    private int windows;

    @Override public void start(Stage first) throws Exception {
        profiles = new Profiles(Path.of(System.getProperty("user.home"), ".qauipsiz-chat", "profiles"));
        server = new RoomServer(profiles, 0);
        new Window(first);
    }
    @Override public void stop() throws Exception { if (server != null) server.close(); }

    private final class Window {
        final Stage stage;
        final BorderPane root = new BorderPane();
        final Label info = label("", "status");
        volatile RoomClient client;
        volatile boolean closed;
        boolean busy;

        Window(Stage stage) {
            this.stage = stage;
            var scene = new Scene(new StackPane(root), 690, 530);
            scene.getStylesheets().add(ChatDesktop.class.getResource("chat.css").toExternalForm());
            stage.setScene(scene);
            stage.setTitle("Qauipsiz Chat");
            stage.setMinWidth(450);
            stage.setMinHeight(425);
            stage.setOnHidden(e -> { closed = true; disconnect(); });
            login();
            stage.show();
            if (++windows > 1) {
                var screen = javafx.stage.Screen.getPrimary().getVisualBounds();
                stage.setX(Math.min(screen.getMaxX() - stage.getWidth(), stage.getX() + 140));
                stage.setY(Math.min(screen.getMaxY() - stage.getHeight(), stage.getY() + 35));
            }
        }

        void login() {
            stage.setTitle("Qauipsiz Chat · Кіру");
            info.setText("");
            var name = new TextField();
            name.setPromptText("Қолданушы аты");
            var pass = new PasswordField();
            pass.setPromptText("Құпиясөз");
            var enter = button("ЭЦҚ арқылы кіру", "primary");
            var register = button("Кілт жасап тіркелу", "secondary");
            enter.setMaxWidth(Double.MAX_VALUE);
            register.setMaxWidth(Double.MAX_VALUE);
            var card = new VBox(12, label("Қауіпсіз чат", "title"), label("Оқу ЭЦҚ кілтін құпиясөзбен ашыңыз.", "muted"),
                    name, pass, enter, register, info);
            card.setMaxWidth(360);
            card.setMaxHeight(Region.USE_PREF_SIZE);
            card.getStyleClass().add("card");
            root.setTop(null); root.setBottom(null);
            root.setCenter(new StackPane(card));
            Runnable signIn = () -> authenticate(false, name, pass, enter, register);
            enter.setOnAction(e -> signIn.run());
            pass.setOnAction(e -> signIn.run());
            register.setOnAction(e -> authenticate(true, name, pass, enter, register));
            Platform.runLater(name::requestFocus);
        }

        void authenticate(boolean create, TextField name, PasswordField pass, Button enter, Button register) {
            if (busy) return;
            String input = name.getText();
            char[] password = pass.getText().toCharArray();
            busy = true;
            enter.setDisable(true); register.setDisable(true);
            info.setText(create ? "Кілт жасалып жатыр…" : "Қолтаңба тексерілуде…");
            Thread.startVirtualThread(() -> {
                try {
                    String user = Profiles.name(input);
                    if (create) profiles.register(user, password);
                    var keys = profiles.unlock(user, password);
                    var connection = new RoomClient(profiles, user, keys, server.port(), server.publicKey());
                    Platform.runLater(() -> {
                        busy = false;
                        if (closed) { closeConnection(connection); return; }
                        client = connection;
                        pass.clear();
                        if (create) chat(user, connection);
                        else showLoginReceipt(user, connection);
                    });
                } catch (Exception ex) {
                    Platform.runLater(() -> { busy = false; info.setText(error(ex)); enter.setDisable(false); register.setDisable(false); });
                } finally { Arrays.fill(password, (char) 0); }
            });
        }

        void showLoginReceipt(String user, RoomClient connection) {
            stage.setTitle("Qauipsiz Chat · ЭЦҚ расталды");
            var receipt = connection.loginReceipt();
            var enter = button("Чатқа өту", "primary");
            enter.setMaxWidth(Double.MAX_VALUE);
            enter.setOnAction(e -> chat(user, connection));
            var signature = new TextArea(receipt.signature());
            signature.setWrapText(true);
            signature.setEditable(false);
            signature.setPrefRowCount(2);
            signature.getStyleClass().add("cipher");
            var challenge = label(receipt.challenge(), "bits");
            challenge.setWrapText(true);
            var fingerprint = label(receipt.publicFingerprint(), "bits");
            fingerprint.setWrapText(true);
            var card = new VBox(8, label("✓  Сервер ЭЦҚ-ны растады", "proof-title"),
                    label("Қолданушы  ·  " + user, "proof-route"),
                    label("Сервердің осы кіруге берген бір реттік коды", "proof-label"), challenge,
                    label("Клиенттің осы кодқа қойған қолтаңбасы", "proof-label"), signature,
                    label("Тіркелген ашық кілттің SHA-256 ізі", "proof-label"), fingerprint, enter);
            card.getStyleClass().add("proof-card");
            var scroll = new ScrollPane(card);
            scroll.setFitToWidth(true);
            scroll.setMaxSize(520, 400);
            scroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
            scroll.getStyleClass().add("proof-scroll");
            var center = new StackPane(scroll);
            center.setPadding(new Insets(14));
            root.setCenter(center);
            Platform.runLater(enter::requestFocus);
        }

        void chat(String user, RoomClient connection) {
            stage.setTitle("Qauipsiz Chat · " + user);
            var add = button("+ Терезе", "light");
            add.setOnAction(e -> new Window(new Stage()));
            var leave = button("Шығу", "light");
            leave.setOnAction(e -> { disconnect(); login(); });
            var top = new HBox(10, label("Qauipsiz Chat", "brand"), spacer(), label(user, "identity"), add, leave);
            top.setAlignment(Pos.CENTER_LEFT);
            top.getStyleClass().add("bar");
            root.setTop(top);
            var users = label("Қосылуда…", "muted");
            var heading = new VBox(4, label("Ортақ чат", "heading"), users);
            heading.setPadding(new Insets(16, 20, 10, 20));
            var messages = new VBox(9);
            messages.setPadding(new Insets(4, 18, 14, 18));
            var scroll = new ScrollPane(messages);
            scroll.setFitToWidth(true);
            messages.heightProperty().addListener((o,a,b) -> scroll.setVvalue(1));
            var empty = new VBox(7, label("Алғашқы хабарды жазыңыз", "empty-title"),
                    label("Әр хабардың шифры мен қолтаңбасын осы чаттан тексере аласыз.", "muted"));
            empty.setAlignment(Pos.CENTER);
            empty.setMouseTransparent(true);
            empty.setPadding(new Insets(18));
            empty.visibleProperty().bind(javafx.beans.binding.Bindings.isEmpty(messages.getChildren()));
            var feed = new BorderPane(new StackPane(scroll, empty));
            feed.setTop(heading);
            root.setCenter(feed);
            var field = new TextField();
            field.setPromptText("Хабар жазыңыз…");
            HBox.setHgrow(field, Priority.ALWAYS);
            var send = button("Жіберу", "primary");
            send.setDisable(true);
            info.setText("Enter басып жіберіңіз");
            var controls = new VBox(5, new HBox(9, field, send), info);
            controls.getStyleClass().add("controls");
            root.setBottom(controls);
            Runnable submit = () -> {
                String text = field.getText().strip();
                if (text.isEmpty() || send.isDisable()) return;
                send.setDisable(true);
                Thread.startVirtualThread(() -> {
                    try {
                        connection.send(text);
                        Platform.runLater(() -> { if (field.getText().strip().equals(text)) field.clear(); });
                    } catch (Exception ex) { Platform.runLater(() -> info.setText(error(ex))); }
                    finally { Platform.runLater(() -> { if (client == connection) send.setDisable(false); }); }
                });
            };
            send.setOnAction(e -> submit.run());
            field.setOnKeyPressed(e -> { if (e.getCode() == KeyCode.ENTER) submit.run(); });
            Thread.startVirtualThread(() -> {
                try {
                    while (true) {
                        var delivery = connection.readDelivery();
                        var event = delivery.event();
                        Platform.runLater(() -> {
                            if (client != connection) return;
                            if (event instanceof RoomClient.Users roster) {
                                users.setText("Онлайн (" + roster.names().size() + ")  ·  " + String.join(", ", roster.names()));
                                if (field.isDisabled()) field.setDisable(false);
                                if (users.getUserData() == null) { send.setDisable(false); users.setUserData(true); }
                            } else if (event instanceof RoomClient.Chat msg) {
                                boolean mine = msg.sender().equals(user);
                                var body = label(msg.text(), "message");
                                body.setWrapText(true);
                                body.maxWidthProperty().bind(scroll.widthProperty().multiply(.72));
                                String time = LocalTime.now().format(DateTimeFormatter.ofPattern("HH:mm"));
                                var inspect = new Hyperlink("Қорғанысын көру  ›");
                                inspect.getStyleClass().add("proof-link");
                                inspect.setOnAction(e -> ProofPane.open((StackPane) stage.getScene().getRoot(), msg, delivery.proof()));
                                var bubble = new VBox(3, label(msg.sender() + "  ·  " + time, "author"), body,
                                        label("✓ Қолтаңба расталды", "verified"), inspect);
                                bubble.getStyleClass().add(mine ? "outgoing" : "incoming");
                                var row = new HBox(bubble);
                                row.setAlignment(mine ? Pos.CENTER_RIGHT : Pos.CENTER_LEFT);
                                if (messages.getChildren().size() >= 250) messages.getChildren().removeFirst();
                                messages.getChildren().add(row);
                            } else if (event instanceof RoomClient.Notice n) { info.setText(n.text()); }
                        });
                    }
                } catch (Exception ex) {
                    closeConnection(connection);
                    Platform.runLater(() -> {
                        if (client == connection) { client = null; send.setDisable(true); field.setDisable(true);
                            info.setText("Байланыс үзілді. Қайта кіру үшін «Шығу» батырмасын басыңыз."); }
                    });
                }
            });
            Platform.runLater(field::requestFocus);
        }

        void disconnect() { RoomClient old = client; client = null; if (old != null) closeConnection(old); }
    }

    private static Region spacer() { var r = new Region(); HBox.setHgrow(r, Priority.ALWAYS); return r; }
    private static Label label(String text, String style) {
        var node = new Label(text); node.getStyleClass().add(style); return node;
    }
    private static Button button(String text, String style) {
        var node = new Button(text); node.getStyleClass().add(style); return node;
    }
    private static String error(Exception ex) { return ex.getMessage() == null ? "Әрекет орындалмады." : ex.getMessage(); }
    private static void closeConnection(RoomClient c) { try { c.close(); } catch (IOException ignored) {} }
}
