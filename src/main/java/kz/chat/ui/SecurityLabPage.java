package kz.chat.ui;

import javafx.application.Platform;
import javafx.geometry.*;
import javafx.scene.Node;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import kz.chat.room.SecurityLab;

/** Full-page view inside the existing stage, not a dialog or second window. */
final class SecurityLabPage {
    private static final String[] NAMES = {"01 / Tampering", "02 / Replay Attack", "03 / Wrong Key", "04 / Key Swap"};
    private static final String[] DESCRIPTIONS = {"Шифрмәтінді өзгерту · AES-GCM", "Қайталанған хабар · ReplayGuard", "Бөтен кілтпен ашу · RSA-OAEP", "MITM үлгісі · сенімді кілтті салыстыру"};
    private SecurityLabPage() {}
    static Node create(Runnable back) {
        var page = new BorderPane(); page.getStyleClass().add("lab-page");
        var backButton = button("← Чатқа қайту", "secondary"); backButton.setOnAction(e -> back.run());
        var gap = new Region(); HBox.setHgrow(gap, Priority.ALWAYS);
        var bar = new HBox(12, label("Q / QAUIPSIZ", "brand"), gap, backButton); bar.setAlignment(Pos.CENTER_LEFT); bar.getStyleClass().add("bar"); page.setTop(bar);
        var title = new VBox(7, label("WORKSPACE / SECURITY LAB", "eyebrow"), label("Шабуыл симуляторы", "title"), wrap("Төрт жергілікті сынақ. Нақты криптографиялық тексерулер, уақытша кілттер және жасанды хабарлар. Чат сессиясына әсер етпейді.", "hero-sub"));
        var choices = new ToggleGroup(); var cards = new GridPane(); cards.setHgap(10); cards.setVgap(10);
        for(int i=0;i<2;i++){ var col = new ColumnConstraints(); col.setPercentWidth(50); col.setHgrow(Priority.ALWAYS); cards.getColumnConstraints().add(col); }
        var modes = SecurityLab.Scenario.values();
        for (int i=0;i<modes.length;i++) {
            var card = new ToggleButton(); card.setToggleGroup(choices); card.setUserData(modes[i]); card.getStyleClass().add("lab-choice");
            var inner = new VBox(5,label(NAMES[i], "heading-small"),wrap(DESCRIPTIONS[i], "muted")); card.setGraphic(inner); card.setMaxWidth(Double.MAX_VALUE); card.setMinHeight(86); GridPane.setHgrow(card,Priority.ALWAYS); cards.add(card,i%2,i/2); if(i==0) card.setSelected(true);
        }
        var run = button("▶ Сынақты іске қосу", "primary"); run.setMaxWidth(Double.MAX_VALUE);
        var verdict = wrap("READY / Сынақ түрін таңдаңыз", "lab-status");
        var console = new TextArea(); console.setEditable(false); console.setWrapText(true); console.setPrefRowCount(7); console.getStyleClass().add("lab-console"); console.setText("[READY] Жергілікті зертхана дайын.");
        var evidence = new TextArea(); evidence.setEditable(false); evidence.setWrapText(true); evidence.setPrefRowCount(5); evidence.getStyleClass().add("lab-console"); evidence.setPromptText("Нақты сынақ деректері осында шығады");
        var output = new VBox(9, label("SECURITY CONSOLE", "eyebrow"), verdict, console, label("ТЕКСЕРУ ДӘЛЕЛІ", "eyebrow"), evidence); output.getStyleClass().add("lab-panel");
        var content = new VBox(16,title,cards,run,output,wrap("Key Swap — толық MITM шабуылы емес, алдын ала сенімді сервер кілтін тексеру демонстрациясы. Replay — ортақ реттік нөмір тексерісінің жергілікті сынағы.","muted")); content.setMaxWidth(940); content.setPadding(new Insets(22));
        var centered = new StackPane(content); centered.setAlignment(Pos.TOP_CENTER); var scroll = new ScrollPane(centered); scroll.setFitToWidth(true); scroll.getStyleClass().add("page-scroll"); page.setCenter(scroll);
        choices.selectedToggleProperty().addListener((o,old,next)-> { if(next==null && old!=null) Platform.runLater(() -> { if(choices.getSelectedToggle()==null) old.setSelected(true); }); });
        run.setOnAction(e -> {
            var selected = choices.getSelectedToggle(); if(selected==null) return;
            var scenario = (SecurityLab.Scenario)selected.getUserData(); run.setDisable(true); cards.setDisable(true);
            verdict.getStyleClass().removeAll("pass","fail"); verdict.setText("RUNNING / Сынақ орындалуда"); console.setText("[RUN] " + scenario.name()); evidence.clear();
            Thread.startVirtualThread(() -> {
                try {
                    var result = new SecurityLab().run(scenario);
                    Platform.runLater(() -> {
                        verdict.setText(result.blocked() ? "✓ BLOCKED / Қорғаныс іске қосылды" : "✕ NOT BLOCKED / Қорғаныс өтпеді"); verdict.getStyleClass().add(result.blocked()?"pass":"fail");
                        console.setText(String.join("\n",result.steps()) + "\n" + (result.blocked()?"[BLOCKED] Сынақ дерегі қабылданбады":"[FAIL] Сынақ дерегі қабылданды")); evidence.setText(result.evidence()); run.setDisable(false); cards.setDisable(false);
                    });
                } catch(Exception ex) { Platform.runLater(() -> { verdict.setText("ERROR / Сынақ аяқталмады"); verdict.getStyleClass().add("fail"); console.appendText("\n[ERROR] " + ex.getClass().getSimpleName() + ": " + ex.getMessage()); run.setDisable(false); cards.setDisable(false); }); }
            });
        });
        return page;
    }
    private static Label label(String s,String style){ var l=new Label(s); l.getStyleClass().add(style); return l; }
    private static Label wrap(String s,String style){ var l=label(s,style); l.setWrapText(true); return l; }
    private static Button button(String s,String style){ var b=new Button(s); b.getStyleClass().add(style); return b; }
}
