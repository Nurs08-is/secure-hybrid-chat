package kz.chat.ui;

import javafx.animation.FadeTransition;
import javafx.application.*;
import javafx.geometry.*;
import javafx.scene.*;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.stage.Stage;
import javafx.stage.FileChooser;
import java.nio.file.Files;
import java.nio.charset.StandardCharsets;
import javafx.util.Duration;
import kz.chat.room.*;
import java.io.IOException;
import java.nio.file.Path;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.*;

public final class ChatDesktop extends Application {
    private Profiles profiles;
    private RoomServer server;
    @Override public void start(Stage first) throws Exception {
        profiles = new Profiles(Path.of(System.getProperty("user.home"), ".qauipsiz-chat", "profiles"));
        server = new RoomServer(profiles, 0);
        new Window(first);
    }
    @Override public void stop() throws Exception { if (server != null) server.close(); }

    private final class Window {
        final Stage stage;
        final BorderPane root = new BorderPane();
        final StackPane host = new StackPane(root);
        final Label info = label("", "status");
        volatile RoomClient client;
        volatile boolean closed;
        boolean busy;
        Path keyFile;
        Window(Stage stage) {
            this.stage = stage;
            var bounds = javafx.stage.Screen.getPrimary().getVisualBounds();
            var scene = new Scene(host, Math.min(1160, bounds.getWidth() - 40), Math.min(740, bounds.getHeight() - 70));
            scene.getStylesheets().add(Objects.requireNonNull(ChatDesktop.class.getResource("chat.css")).toExternalForm());
            stage.setScene(scene);
            stage.setMinWidth(690); stage.setMinHeight(480);
            stage.setOnHidden(e -> { closed = true; disconnect(); });
            login(); stage.show();
        }
        void reset() {
            root.setTop(null); root.setBottom(null); root.setLeft(null); root.setRight(null); root.setCenter(null);
            host.getChildren().setAll(root); root.setDisable(false); info.setText("");
        }
        void login() {
            reset(); keyFile = null; stage.setTitle("Qauipsiz | Identity gateway");
            var name = new TextField(); name.setPromptText("Мысалы: nurs");
            var pass = new PasswordField(); pass.setPromptText("Жеке кілт құпиясөзі");
            var enter = button("ЭЦҚ арқылы кіру  →", "primary");
            var register = button("Жаңа оқу кілтін жасау", "secondary");
            var export = button("Бұрынғы кілтті шығару", "secondary");
            var choose = button("Кілт файлын таңдау (.qkey)", "secondary");
            var chosen = wrap("Кілт таңдалмаған", "muted");
            choose.setMaxWidth(Double.MAX_VALUE); export.setMaxWidth(Double.MAX_VALUE);
            choose.setOnAction(e -> {
                var picker = new FileChooser(); picker.setTitle("Оқу ЭЦҚ кілті");
                picker.getExtensionFilters().add(new FileChooser.ExtensionFilter("Qauipsiz кілті", "*.qkey", "*.profile"));
                var file = picker.showOpenDialog(stage);
                if(file != null && !busy) { keyFile = file.toPath(); chosen.setText(file.getName()); }
            });
            enter.setMaxWidth(Double.MAX_VALUE); register.setMaxWidth(Double.MAX_VALUE);
            var card = new VBox(10, label("IDENTITY GATEWAY / 01", "eyebrow"), label("Жүйеге кіру", "title"),
                    wrap("Жеке кілтіңіз арқылы кім екеніңізді растаңыз.", "muted"), label("Қолданушы аты", "field-label"), name,
                    label("Оқу ЭЦҚ файлы", "field-label"), choose, chosen, label("Кілт құпиясөзі", "field-label"), pass, enter, register, export, info,
                    wrap("Оқу ЭЦҚ: ҚР ҰКО сертификаты емес. Кілт файлын ешкімге бермеңіз.", "muted"));
            card.getStyleClass().add("card"); card.setMaxWidth(420); card.setMaxHeight(Region.USE_PREF_SIZE);
            var brand = new VBox(15, label("Q /  QAUIPSIZ", "brand"), label("SECURE WORKSPACE", "eyebrow"),
                    label("Сенімді\nбайланыс.", "hero"), wrap("Хабарламаны тек оның алушысы аша алады.", "hero-sub"),
                    feature("01", "AES-GCM", "Хабарламаны шифрлау"), feature("02", "RSA-OAEP", "Кілтті қауіпсіз жеткізу"),
                    feature("03", "SHA256withRSA", "Цифрлық қолтаңба"));
            brand.getStyleClass().add("login-hero"); brand.setAlignment(Pos.CENTER_LEFT); brand.setPrefWidth(440); brand.setMinWidth(245);
            var form = new StackPane(card); form.setPadding(new Insets(24)); HBox.setHgrow(form, Priority.ALWAYS);
            var layout = new HBox(brand, form); 
            var page = new ScrollPane(layout); page.setFitToWidth(true); page.setFitToHeight(false); page.getStyleClass().add("page-scroll");
            root.setCenter(page); animate(card);
            enter.setOnAction(e -> authenticate(name, pass, enter, register));
            pass.setOnAction(e -> authenticate(name, pass, enter, register));
            register.setOnAction(e -> issueKey(true, name, pass, chosen));
            export.setOnAction(e -> issueKey(false, name, pass, chosen));
            Platform.runLater(name::requestFocus);
        }
        void issueKey(boolean create, TextField name, PasswordField pass, Label chosen) {
            if (busy) return;
            String user;
            try { user = Profiles.name(name.getText()); } catch(Exception ex) { info.setText(error(ex)); return; }
            var picker = new FileChooser(); picker.setTitle("Оқу кілтін сақтау");
            picker.getExtensionFilters().add(new FileChooser.ExtensionFilter("Qauipsiz кілті", "*.qkey"));
            picker.setInitialFileName("qauipsiz-id.qkey");
            var file = picker.showSaveDialog(stage); if(file == null) return;
            Path dest = file.toPath();
            if (Files.exists(dest)) { info.setText("Жаңа файл атауын таңдаңыз. Бар кілт өшірілмейді."); return; }
            char[] password = pass.getText().toCharArray(); busy = true; info.setText("Қорғалған кілт дайындалуда…");
            Thread.startVirtualThread(() -> {
                try { if(create) profiles.registerExternal(user,password,dest); else profiles.exportKey(user,password,dest);
                    Platform.runLater(() -> { busy=false; if(closed) return; keyFile=dest; chosen.setText(dest.getFileName().toString()); info.setText("Кілт сақталды. Енді ЭЦҚ арқылы кіріңіз."); });
                } catch(Exception ex) { Platform.runLater(() -> { busy=false; info.setText(error(ex)); }); }
                finally { Arrays.fill(password,(char)0); }
            });
        }
        void authenticate(TextField name, PasswordField pass, Button enter, Button register) {
            if (busy) return;
            String input = name.getText(); Path selectedKey = keyFile;
            if(selectedKey == null) { info.setText("Алдымен оқу ЭЦҚ файлын таңдаңыз."); return; }
            char[] password = pass.getText().toCharArray();
            busy = true; enter.setDisable(true); register.setDisable(true);
            info.setText("Сервер қолтаңбаны тексеруде…");
            Thread.startVirtualThread(() -> {
                try {
                    String user = Profiles.name(input);
                    var keys = profiles.unlockFile(user, selectedKey, password);
                    var connection = new RoomClient(profiles, user, keys, server.port(), server.publicKey());
                    Platform.runLater(() -> { busy = false; if (closed) { closeConnection(connection); return; }
                        client = connection; pass.clear(); receipt(user, connection, true); });
                } catch (Exception ex) {
                    Platform.runLater(() -> { busy = false; info.setText(error(ex)); enter.setDisable(false); register.setDisable(false); });
                } finally { Arrays.fill(password, (char) 0); }
            });
        }
        void receipt(String user, RoomClient connection, boolean initial) {
            var r = connection.loginReceipt();
            String registeredAt;
            try { registeredAt = profiles.registeredAt(user); } catch(IOException ex) { registeredAt = "Белгісіз"; }
            var close = button(initial ? "Жұмыс кеңістігін ашу  →" : "Чатқа қайту", "primary");
            close.setMaxWidth(Double.MAX_VALUE);
            var card = new VBox(12, label("IDENTITY / VERIFIED", "eyebrow"), label("✓  Қолтаңба расталды", "title"),
                    wrap("Сервер «" + user + "» аккаунтының оқу ЭЦҚ кілтін тексерді.", "muted"),
                    feature("✓", "01  Challenge", "Сервер бір реттік код берді"), feature("✓", "02  Sign", "Жабық кілт кодқа қол қойды"),
                    feature("✓", "03  Verify", "Сервер ашық кілтпен растады"),
                    label("КІЛТ ПАСПОРТЫ / ОҚУ ЭЦҚ", "eyebrow"), wrap("Иесі: " + user + "\nПрофиль файлының жасалған уақыты: " + registeredAt + "\nАлгоритм: SHA256withRSA", "hero-sub"), label("БІР РЕТТІК КОД", "eyebrow"), wrap(r.challenge(), "bits"), label("SHA-256  /  АШЫҚ КІЛТ ІЗІ", "eyebrow"),
                    wrap(r.publicFingerprint(), "bits"), label("ЦИФРЛЫҚ ҚОЛТАҢБА / BASE64", "eyebrow"), code(r.signature()), close);
            card.getStyleClass().add("proof-card"); card.setMaxWidth(650);
            var pane = new ScrollPane(card); pane.setFitToWidth(true); pane.setMaxWidth(650); pane.setMaxHeight(690); pane.getStyleClass().add("proof-scroll");
            var overlay = new StackPane(pane); overlay.getStyleClass().add("shade"); overlay.setPadding(new Insets(16));
            if (initial) { reset(); root.setCenter(overlay); close.setOnAction(e -> chat(user, connection)); }
            else { if (host.getChildren().size() > 1) return; root.setDisable(true); host.getChildren().add(overlay);
                close.setOnAction(e -> { host.getChildren().remove(overlay); root.setDisable(false); }); }
            animate(card);
        }
        void chat(String user, RoomClient connection) {
            reset(); stage.setTitle("Qauipsiz | " + user);
            new Workspace(user, connection);
        }
        void disconnect() { RoomClient old = client; client = null; if (old != null) closeConnection(old); }

        private final class Workspace {
            final String user; final RoomClient connection;
            final Label count = label("0", "metric-value"), onlineCount = label("0", "metric-value"), state = label("● Қосылуда", "muted");
            final Label heading = label("Ортақ чат", "heading"), subtitle = label("Қатысушылар тізімін күтіңіз", "muted");
            final Label roomLabel = label("WORKSPACE / 01", "eyebrow");
            final VBox messages = new VBox(12), people = new VBox(6), activity = new VBox(9);
            final ScrollPane scroll = new ScrollPane(messages);
            final TextField field = new TextField();
            final Button send = button("Жіберу  →", "primary");
            final Button sign = button("ЭЦҚ қою", "secondary"), attach = button("Құжат + ЭЦҚ", "secondary");
            final Map<String, ArrayList<RoomClient.Delivery>> history = new HashMap<>();
            final Map<String,Integer> unread = new HashMap<>();
            final Map<String,String> drafts = new HashMap<>();
            final Map<RoomClient.Delivery,String> times = new WeakHashMap<>();
            final Set<String> known = new TreeSet<>();
            List<String> online = List.of(); String selected = ""; boolean ready, sending; int verified;
            Workspace(String user, RoomClient connection) {
                this.user = user; this.connection = connection;
                var add = button("+ Терезе", "secondary"); add.setOnAction(e -> new Window(new Stage()));
                var leave = button("Шығу", "light"); leave.setOnAction(e -> { disconnect(); login(); });
                var security = button("Қауіпсіздік", "secondary"); security.setOnAction(e -> showSecurity());
                var lab = button("Security Lab", "secondary"); lab.setOnAction(e -> showLab());
                state.visibleProperty().bind(stage.widthProperty().greaterThanOrEqualTo(920));
                state.managedProperty().bind(state.visibleProperty());
                var top = new HBox(10, label("Q / QAUIPSIZ", "brand"), state, spacer(), lab, security, add, leave);
                top.setAlignment(Pos.CENTER_LEFT); top.getStyleClass().add("bar"); root.setTop(top);
                var profile = new HBox(10, avatar(user), new VBox(3, label(user, "identity"), label("Оқу ЭЦҚ расталды", "verified")));
                profile.setAlignment(Pos.CENTER_LEFT);
                var peopleScroll = new ScrollPane(people); peopleScroll.setFitToWidth(true); peopleScroll.getStyleClass().add("side-scroll"); VBox.setVgrow(peopleScroll, Priority.ALWAYS);
                var left = new VBox(14, profile, new Separator(), label("АРНАЛАР / ҚАТЫСУШЫЛАР", "eyebrow"), peopleScroll,
                        wrap("LOCAL RELAY  ·  TCP\nДемо: осы компьютердегі терезелер", "muted"));
                left.getStyleClass().add("sidebar"); left.setPrefWidth(215); left.setMinWidth(175); root.setLeft(left);
                var title = new VBox(4, roomLabel, heading, subtitle); title.getStyleClass().add("chat-heading");
                messages.getStyleClass().add("messages"); scroll.setFitToWidth(true); scroll.getStyleClass().add("feed-scroll");
                messages.heightProperty().addListener((o,a,b) -> scroll.setVvalue(1));
                var empty = new VBox(10, label("◈", "empty-icon"), label("Қорғалған байланыс", "empty-title"), wrap("Хабар жіберіп, оның нақты шифры мен қолтаңбасын тексеріңіз.", "muted"));
                empty.setAlignment(Pos.CENTER); empty.setMouseTransparent(true); empty.setMaxWidth(340);
                empty.visibleProperty().bind(javafx.beans.binding.Bindings.isEmpty(messages.getChildren()));
                field.setPromptText("Хабарлама жазыңыз…"); HBox.setHgrow(field, Priority.ALWAYS);
                field.setDisable(true); send.setDisable(true);
                var input = new HBox(8, field, send); input.setAlignment(Pos.CENTER_LEFT);
                var actions = new HBox(8, sign, attach); actions.setAlignment(Pos.CENTER_LEFT);
                sign.setOnAction(e -> signedNote()); attach.setOnAction(e -> signedFile());
                var controls = new VBox(7, actions, input, info); controls.getStyleClass().add("controls");
                var feed = new BorderPane(new StackPane(scroll, empty)); feed.setTop(title); feed.setBottom(controls); root.setCenter(feed);
                var right = new VBox(12, label("SECURITY / LIVE", "eyebrow"), label("Қорғаныс орталығы", "heading-small"),
                        metric("Расталған хабарлар", count), metric("Онлайн қатысушылар", onlineCount),
                        feature("01", "AES-GCM", "Әр алушыға шифрланған көшірме"), feature("02", "RSA-OAEP", "AES кілтін орау"), feature("03", "SHA256withRSA", "Қолтаңбаны тексеру"),
                        label("СЕССИЯ ОҚИҒАЛАРЫ", "eyebrow"), activity);
                right.getStyleClass().add("security-panel");
                var side = new ScrollPane(right); side.setFitToWidth(true); side.setPrefWidth(255); side.setMinWidth(215); side.getStyleClass().add("side-scroll"); root.setRight(side);
                // The toolbar still opens the security center on narrow windows.
                side.visibleProperty().bind(stage.widthProperty().greaterThanOrEqualTo(980)); side.managedProperty().bind(side.visibleProperty());
                send.setOnAction(e -> submit()); field.setOnAction(e -> submit());
                event("Сервер кіру қолтаңбасын растады"); refreshPeople(); choose("");
                Thread.startVirtualThread(this::readLoop);
            }
            void refreshPeople() {
                people.getChildren().clear();
                people.getChildren().add(roomButton("", "#  Ортақ чат", "Барлық онлайн қатысушылар"));
                people.getChildren().add(label("ЖЕКЕ ХАБАРЛАР", "eyebrow"));
                for (String person : known) people.getChildren().add(roomButton(person, person, online.contains(person) ? "● Онлайн" : "○ Офлайн"));
            }
            Button roomButton(String key, String text, String sub) {
                int n = unread.getOrDefault(key, 0);
                var b = button("", selected.equals(key) ? "room-selected" : "room-button");
                var title = new VBox(3, label(text + (n > 0 ? "  · " + n : ""), "room-name"), label(sub, "muted"));
                var line = new HBox(8, avatar(key.isEmpty() ? "#" : key), title); line.setAlignment(Pos.CENTER_LEFT);
                b.setGraphic(line); b.setMaxWidth(Double.MAX_VALUE); b.setOnAction(e -> choose(key)); return b;
            }
            void choose(String key) {
                drafts.put(selected, field.getText()); selected = key; field.setText(drafts.getOrDefault(key, "")); unread.remove(key);
                heading.setText(key.isEmpty() ? "Ортақ чат" : key); roomLabel.setText(key.isEmpty() ? "CHANNEL / GENERAL" : "PRIVATE / DIRECT MESSAGE");
                messages.getChildren().clear(); for (var d : history.getOrDefault(key, new ArrayList<>())) render(d);
                refreshPeople(); updateState(); Platform.runLater(() -> scroll.setVvalue(1));
            }
            void updateState() {
                boolean enabled = ready && client == connection && (selected.isEmpty() || online.contains(selected));
                field.setDisable(!enabled); send.setDisable(!enabled || sending); sign.setDisable(!enabled || sending); attach.setDisable(!enabled || sending);
                subtitle.setText(!ready ? "Байланыс жоқ немесе қосылуда" : selected.isEmpty() ? online.size() + " онлайн · қорғалған ортақ арна" : online.contains(selected) ? "● Онлайн · жеке шифрланған хабар" : "○ Офлайн · жіберу қолжетімсіз");
            }
            void submit() {
                String text = field.getText().strip(); if (text.isEmpty() || send.isDisable()) return;
                String target = selected; sending = true; updateState(); info.setText("Шифрлануда…");
                Thread.startVirtualThread(() -> {
                    try { if (target.isEmpty()) connection.send(text); else connection.sendPrivate(target, text);
                        Platform.runLater(() -> { if (client == connection) { if (selected.equals(target) && field.getText().strip().equals(text)) field.clear();
                            else if (drafts.getOrDefault(target, "").strip().equals(text)) drafts.remove(target); info.setText("Хабар серверге жіберілді"); } });
                    } catch (Exception ex) { Platform.runLater(() -> { if (client == connection) info.setText(error(ex)); }); }
                    finally { Platform.runLater(() -> { sending = false; if (client == connection) updateState(); }); }
                });
            }
            void signedNote() {
                if(sign.isDisable()) return;
                String text = field.getText().strip();
                if(text.isEmpty()) { info.setText("Маңызды хабар мәтінін жазыңыз."); return; }
                confirmSigned("NOTE", "Маңызды хабар", text.getBytes(StandardCharsets.UTF_8), text);
            }
            void signedFile() {
                if(attach.isDisable()) return;
                var chooser = new FileChooser(); chooser.setTitle("Қол қойылатын шағын құжат (12 КБ дейін)");
                var file = chooser.showOpenDialog(stage); if(file == null) return;
                try {
                    byte[] bytes; try(var in=Files.newInputStream(file.toPath())) { bytes=in.readNBytes(SignedArtifact.MAX_BYTES+1); }
                    confirmSigned("FILE",file.getName(),bytes,null);
                } catch(Exception ex) { info.setText(error(ex)); }
            }
            void confirmSigned(String kind, String name, byte[] bytes, String draft) {
                String target=selected;
                if(bytes.length == 0 || bytes.length > SignedArtifact.MAX_BYTES) { info.setText("Дерек 1–12 КБ болсын."); return; }
                var alert = new Alert(Alert.AlertType.CONFIRMATION); alert.initOwner(stage);
                alert.setTitle("ЭЦҚ арқылы растау"); alert.setHeaderText(name);
                alert.setContentText("Алушы: " + (target.isEmpty()?"Ортақ чат":target) + "\n" + bytes.length + " байт · жеке кілтіңізбен қол қойылады.");
                if(alert.showAndWait().orElse(ButtonType.CANCEL) != ButtonType.OK) return;
                sending=true; updateState(); info.setText("Цифрлық қолтаңба жасалуда…");
                Thread.startVirtualThread(() -> {
                    try { connection.sendSigned(target,kind,name,bytes); Platform.runLater(() -> {
                        if(client == connection) { if(draft != null && selected.equals(target) && field.getText().strip().equals(draft)) field.clear(); info.setText("Қол қойылған дерек жіберілді"); }
                    }); } catch(Exception ex) { Platform.runLater(() -> { if(client==connection) info.setText(error(ex)); }); }
                    finally { Platform.runLater(() -> { sending=false; if(client==connection) updateState(); }); }
                });
            }
            void inspectArtifact(SignedArtifact a) {
                try {
                    var key = profiles.publicKey(a.author()); var original = a.content();
                    var verdict = wrap(a.verify(original,key)?"✓ Түпнұсқа расталды":"× Қолтаңба жарамсыз", "verified");
                    var dialog = new Dialog<Void>(); dialog.initOwner(stage); dialog.setTitle("Құжат / цифрлық қолтаңба");
                    var save = button("Түпнұсқаны сақтау", "secondary");
                    save.setOnAction(e -> { var picker=new FileChooser(); picker.setInitialFileName(a.kind().equals("NOTE")?"signed-note.txt":a.name()); var file=picker.showSaveDialog(stage); if(file!=null) try { Files.write(file.toPath(), original, java.nio.file.StandardOpenOption.CREATE_NEW, java.nio.file.StandardOpenOption.WRITE); verdict.setText("Түпнұсқа сақталды"); } catch(Exception ex) { verdict.setText(error(ex)); } });
                    var compare = button("Басқа файлды тексеру", "secondary");
                    compare.setOnAction(e -> { var picker=new FileChooser(); var file=picker.showOpenDialog(stage); if(file!=null) try { byte[] data; try(var in=Files.newInputStream(file.toPath())) { data=in.readNBytes(SignedArtifact.MAX_BYTES+1); } verdict.setText(a.verify(data,key)?"✓ Файл түпнұсқамен сәйкес":"× Файл өзгерген: қолтаңба жарамсыз"); } catch(Exception ex) { verdict.setText(error(ex)); } });
                    var tamper=button("1 битті өзгерту", "secondary"); tamper.setOnAction(e -> { try { var changed=original.clone(); changed[0]^=1; verdict.setText(a.verify(changed,key)?"Қолтаңба жарамды":"× Өзгеріс анықталды: қолтаңба жарамсыз"); } catch(Exception ex) { verdict.setText(error(ex)); } });
                    var restore=button("Түпнұсқаны тексеру", "secondary"); restore.setOnAction(e -> { try { verdict.setText(a.verify(original,key)?"✓ Түпнұсқа расталды":"× Қолтаңба жарамсыз"); } catch(Exception ex) { verdict.setText(error(ex)); } });
                    var card=new VBox(9,label(a.name(),"heading"),wrap("Қол қойған: "+a.author()+"\nУақыты: "+a.time()+"\n"+original.length+" байт", "hero-sub"),label("SHA-256", "eyebrow"),wrap(a.sha256(),"bits"),label("ҚОЛТАҢБА / BASE64", "eyebrow"),code(Base64.getEncoder().encodeToString(a.signature())),verdict,new HBox(8,tamper,restore),new HBox(8,save,compare));
                    card.getStyleClass().add("proof-card"); var sc=new ScrollPane(card); sc.setFitToWidth(true); sc.setPrefViewportWidth(560); sc.setPrefViewportHeight(430);
                    dialog.getDialogPane().getStylesheets().add(ChatDesktop.class.getResource("chat.css").toExternalForm()); dialog.getDialogPane().setContent(sc); dialog.getDialogPane().getButtonTypes().add(ButtonType.CLOSE); dialog.showAndWait();
                } catch(Exception ex) { info.setText(error(ex)); }
            }
            void readLoop() {
                try { while (true) { var d = connection.readDelivery(); Platform.runLater(() -> accept(d)); } }
                catch (Exception ex) { closeConnection(connection); Platform.runLater(() -> {
                    if (client == connection) { client = null; ready = false; online = List.of(); onlineCount.setText("0"); state.setText("○ Байланыс үзілді");
                        info.setText("Байланыс үзілді. Қайта кіру үшін «Шығу» басыңыз."); event("Сессия аяқталды"); refreshPeople(); updateState(); }
                }); }
            }
            void accept(RoomClient.Delivery d) {
                if (client != connection) return;
                if (d.event() instanceof RoomClient.Users roster) {
                    online = roster.names(); known.addAll(online); known.remove(user); ready = true;
                    onlineCount.setText(Integer.toString(online.size())); state.setText("● Қорғалған сессия"); refreshPeople(); updateState();
                } else if (d.event() instanceof RoomClient.Chat msg) {
                    String key = d.privatePeer() == null ? "" : d.privatePeer(); if (!key.isEmpty()) known.add(key);
                    times.put(d, LocalTime.now().format(DateTimeFormatter.ofPattern("HH:mm")));
                    var list = history.computeIfAbsent(key, k -> new ArrayList<>()); list.add(d);
                    if (list.size() > 250) list.removeFirst();
                    verified++; count.setText(Integer.toString(verified)); event("Қолтаңба расталды · " + msg.sender());
                    if (key.equals(selected)) { if (messages.getChildren().size() >= 250) messages.getChildren().removeFirst(); render(d); }
                    else { unread.merge(key, 1, Integer::sum); refreshPeople(); }
                } else if (d.event() instanceof RoomClient.Notice notice) { info.setText(notice.text()); event(notice.text()); }
            }
            void render(RoomClient.Delivery d) {
                var msg = (RoomClient.Chat) d.event(); boolean mine = msg.sender().equals(user);
                var body = wrap(msg.text(), "message"); body.maxWidthProperty().bind(scroll.widthProperty().multiply(.68));
                var proof = new Hyperlink("◈  Шифр мен қолтаңбаны тексеру"); proof.getStyleClass().add("proof-link");
                proof.setOnAction(e -> ProofPane.open(host, msg, d.proof(), d.privatePeer()));
                var bubble = new VBox(6, label(msg.sender() + "  ·  " + times.getOrDefault(d, ""), "author"), body, label("✓ Қолтаңба расталды", "verified"), proof);
                if(d.artifact() != null) {
                    var artifact = d.artifact();
                    bubble.getChildren().addFirst(label(artifact.kind().equals("NOTE")?"◆ ЭЦҚ ҚОЙЫЛҒАН МАҢЫЗДЫ ХАБАР":"◆ ЭЦҚ ҚОЙЫЛҒАН ҚҰЖАТ", "verified"));
                    var inspect=button("Қолтаңба / құжатты ашу", "secondary"); inspect.setOnAction(e -> inspectArtifact(artifact)); bubble.getChildren().add(inspect);
                }
                bubble.getStyleClass().add(mine ? "outgoing" : "incoming");
                var row = new HBox(8, bubble); row.setAlignment(mine ? Pos.CENTER_RIGHT : Pos.CENTER_LEFT); messages.getChildren().add(row); animate(bubble);
            }
            void event(String text) {
                activity.getChildren().addFirst(wrap(LocalTime.now().format(DateTimeFormatter.ofPattern("HH:mm:ss")) + "  ·  " + text, "event"));
                if (activity.getChildren().size() > 6) activity.getChildren().removeLast();
            }
            void showLab() {
                if (host.getChildren().size() != 1 || host.getChildren().getFirst() != root) return;
                var page = SecurityLabPage.create(() -> {
                    host.getChildren().setAll(root);
                    stage.setTitle("Qauipsiz | " + user);
                    updateState();
                });
                host.getChildren().setAll(page);
                stage.setTitle("Qauipsiz | Security Lab");
            }
            void showSecurity() {
                if (host.getChildren().size() > 1) return;
                var back = button("Жабу", "secondary"); var identity = button("Кіру дәлелін көру", "primary");
                var copies = new VBox(8); for (Node n : activity.getChildren()) if (n instanceof Label l) copies.getChildren().add(wrap(l.getText(), "event"));
                var content = new VBox(12, new HBox(10, label("Қауіпсіздік орталығы", "heading"), spacer(), back),
                        wrap("Осы сессияда қабылданған және расталған хабарлар: " + verified, "hero-sub"),
                        feature("01", "AES-GCM", "Хабардың құпиялығы және тұтастығы"), feature("02", "RSA-OAEP", "Алушының ашық кілтімен AES кілтін қорғау"),
                        feature("03", "SHA256withRSA", "Жіберушінің қолтаңбасын тексеру"), label("СОҢҒЫ ОҚИҒАЛАР", "eyebrow"), copies, identity);
                content.getStyleClass().add("proof-card"); var sc = new ScrollPane(content); sc.setFitToWidth(true); sc.setMaxSize(600, 640); sc.getStyleClass().add("proof-scroll");
                var overlay = new StackPane(sc); overlay.setPadding(new Insets(16)); overlay.getStyleClass().add("shade"); root.setDisable(true); host.getChildren().add(overlay);
                Runnable close = () -> { host.getChildren().remove(overlay); root.setDisable(false); };
                back.setOnAction(e -> close.run()); identity.setOnAction(e -> { close.run(); receipt(user, connection, false); });
            }
        }
    }
    private static VBox metric(String title, Label value) { var b = new VBox(4, label(title, "muted"), value); b.getStyleClass().add("metric"); return b; }
    private static HBox feature(String index, String title, String description) {
        var number = label(index, "feature-index"); var text = new VBox(3, label(title, "feature-title"), wrap(description, "muted")); HBox.setHgrow(text, Priority.ALWAYS);
        var row = new HBox(9, number, text); row.setAlignment(Pos.CENTER_LEFT); row.getStyleClass().add("feature"); return row;
    }
    private static Label avatar(String text) { var a = label(text.substring(0,1).toUpperCase(Locale.ROOT), "avatar"); a.setAlignment(Pos.CENTER); return a; }
    private static TextArea code(String value) { var t = new TextArea(value); t.setWrapText(true); t.setEditable(false); t.setPrefRowCount(2); t.getStyleClass().add("cipher"); return t; }
    private static void animate(Node n) { var f = new FadeTransition(Duration.millis(180), n); f.setFromValue(.3); f.setToValue(1); f.play(); }
    private static Region spacer() { var r = new Region(); HBox.setHgrow(r, Priority.ALWAYS); return r; }
    private static Label label(String text, String style) { var l = new Label(text); l.getStyleClass().add(style); return l; }
    private static Label wrap(String text, String style) { var l = label(text, style); l.setWrapText(true); return l; }
    private static Button button(String text, String style) { var b = new Button(text); b.getStyleClass().add(style); return b; }
    private static String error(Exception ex) { return ex.getMessage() == null ? "Әрекет орындалмады." : ex.getMessage(); }
    private static void closeConnection(RoomClient c) { try { c.close(); } catch (IOException ignored) {} }
}
