package burp;

import burp.chat.ChatTool;
import burp.chat.Conversation;
import burp.chat.Entry;
import burp.engine.AgentControl;
import burp.i18n.I18n;
import org.json.JSONObject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import javax.swing.*;
import javax.swing.plaf.basic.BasicHTML;
import java.awt.*;
import java.awt.event.ActionEvent;
import java.awt.image.BufferedImage;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The conversation screen, built without a window: what the user writes and presses reaches the right task,
 * what they are in the middle of survives a redraw, and foreign text is shown as text.
 */
class ChatPanelTest {

    private static final String READ = "{\"say\":\"bakıyorum\",\"calls\":[{\"tool\":\"probe\",\"args\":{\"risk\":\"READ\"}}]}";
    private static final String WRITE = "{\"say\":\"deneyeceğim\",\"calls\":[{\"tool\":\"probe\",\"args\":{\"risk\":\"WRITE\"}}]}";
    private static final String SCAN = "{\"say\":\"tarayacağım\",\"calls\":[{\"tool\":\"probe\",\"args\":{\"risk\":\"SCAN\"}}]}";

    private FakeHost host;
    private ChatPanel panel;

    @BeforeAll
    static void noDisplayNeeded() {
        System.setProperty("java.awt.headless", "true");
        I18n.setLang("tr");
        ScanLogger.get().setEnabled(false); // a test run must not write into the user's scan log
    }

    @AfterEach
    void close() throws Exception {
        I18n.setLang("tr");
        if (panel != null) edt(panel::dispose);
    }

    // ------------------------------------------------------------------ a scripted extension

    /** A conversation whose model says what the test puts into {@link #replies}, and thinks while that is empty. */
    private static final class Talk {
        final BlockingQueue<String> replies = new LinkedBlockingQueue<>();
        final List<String> asked = new CopyOnWriteArrayList<>();
        final AtomicInteger runs = new AtomicInteger();
        final Conversation c = new Conversation(messages -> {
            asked.add(messages.get(messages.size() - 1).getContent());
            return replies.take();
        }, new Conversation.Env() {
            @Override public String systemPrompt(Conversation x) { return "S"; }
            @Override public List<ChatTool> tools(Conversation x) { return Collections.singletonList(tool()); }
            @Override public AgentControl.ToolPolicy policy(String t) { return AgentControl.ToolPolicy.MODE; }
            @Override public String skill(String n) { return null; }
        }, 20_000, 60);

        Talk(String... first) { replies.addAll(Arrays.asList(first)); }

        private ChatTool tool() {
            return new ChatTool() {
                @Override public String name() { return "probe"; }
                @Override public String usage() { return "probe"; }
                @Override public Call prepare(final JSONObject a) {
                    return new Call() {
                        @Override public Risk risk() { return Risk.valueOf(a.getString("risk")); }
                        @Override public String title() { return "PUT /limits"; }
                        @Override public String preview() { return "PUT /limits HTTP/1.1\r\n\r\namount=1\u202E9"; }
                        @Override public Result run(Progress p) {
                            runs.incrementAndGet();
                            if (a.optBoolean("empty")) return Result.nothing("nothing matches", "yok");
                            return Result.exchange("ok", "200", "r1", "GET /one HTTP/1.1".getBytes(), "HTTP/1.1 200 OK".getBytes());
                        }
                    };
                }
            };
        }
    }

    private static final class FakeHost implements ChatPanel.Host {
        final Deque<Conversation> next = new ArrayDeque<>();
        volatile List<TaskPanel.Target> targets = Arrays.asList(
                new TaskPanel.Target("shop.test", null, true), new TaskPanel.Target("other.test", null, true));
        volatile String problem;
        volatile boolean confirm;
        final AtomicInteger asked = new AtomicInteger(), settings = new AtomicInteger(), fullScan = new AtomicInteger();
        final List<String> repeater = new CopyOnWriteArrayList<>();
        final List<Conversation> changed = new CopyOnWriteArrayList<>(), deleted = new CopyOnWriteArrayList<>();
        @Override public void changed(Conversation c) { changed.add(c); }
        @Override public void deleted(Conversation c) { deleted.add(c); }

        FakeHost(Talk... talks) { for (Talk t : talks) next.add(t.c); }

        @Override public Conversation create() { return next.isEmpty() ? new Talk().c : next.poll(); }
        @Override public List<TaskPanel.Target> targets() { return targets; }
        @Override public String aiProblem() { return problem; }
        @Override public List<String> skills() { return Arrays.asList("api-security", "auth-jwt"); }
        @Override public boolean confirmTestEnvironment() { asked.incrementAndGet(); return confirm; }
        @Override public void sendToRepeater(String target, byte[] r, String n) { repeater.add(target + "|" + new String(r)); }
        @Override public void openFindings() { }
        @Override public void openSettings() { settings.incrementAndGet(); }
        @Override public void openFullScan() { fullScan.incrementAndGet(); }
    }

    // ------------------------------------------------------------------ helpers

    private ChatPanel open(FakeHost h) throws Exception {
        host = h;
        edt(() -> {
            panel = new ChatPanel(host);
            panel.setSize(1100, 720);
        });
        until(() -> !panel.loadingChoices());
        return panel;
    }

    private static void edt(Runnable r) throws Exception { SwingUtilities.invokeAndWait(r); }

    /** Wait until {@code cond}, read on the event thread, holds. */
    private static void until(final BooleanSupplier cond) throws Exception {
        long deadline = System.currentTimeMillis() + 10_000;
        final boolean[] ok = new boolean[1];
        while (true) {
            edt(() -> ok[0] = cond.getAsBoolean());
            if (ok[0]) return;
            if (System.currentTimeMillis() > deadline) fail("timed out");
            Thread.sleep(5);
        }
    }

    private static <T extends Component> List<T> all(Container root, Class<T> type) {
        List<T> out = new ArrayList<>();
        for (Component c : root.getComponents()) {
            if (type.isInstance(c)) out.add(type.cast(c));
            if (c instanceof Container) out.addAll(all((Container) c, type));
        }
        return out;
    }

    private static boolean visible(Component c) {
        for (Component x = c; x != null; x = x.getParent()) if (!x.isVisible()) return false;
        return true;
    }

    private List<AbstractButton> buttons(String key) {
        List<AbstractButton> out = new ArrayList<>();
        for (AbstractButton b : all(panel, AbstractButton.class)) {
            if (I18n.t(key).equals(b.getText()) && visible(b)) out.add(b);
        }
        return out;
    }

    private AbstractButton button(String key) {
        List<AbstractButton> found = buttons(key);
        assertFalse(found.isEmpty(), "no button \"" + I18n.t(key) + "\"");
        return found.get(0);
    }

    private void press(String key) throws Exception { edt(() -> button(key).doClick()); }

    private boolean shows(String text) {
        for (JLabel l : all(panel, JLabel.class)) if (l.getText() != null && l.getText().contains(text) && visible(l)) return true;
        for (JTextArea a : all(panel, JTextArea.class)) if (a.getText().contains(text) && visible(a)) return true;
        return false;
    }

    private void untilShown(final String text) throws Exception { until(() -> shows(text)); }

    private JTextArea input() {
        for (JTextArea a : all(panel, JTextArea.class)) if (a.isEditable()) return a;
        throw new AssertionError("no message box");
    }

    private void key(String action) {
        input().getActionMap().get(action).actionPerformed(new ActionEvent(input(), 0, ""));
    }

    private void write(final String text) throws Exception {
        edt(() -> {
            input().setText(text);
            key("chat.enter");
        });
    }

    private void untilCard() throws Exception { until(() -> !buttons("chat.ui.approval.no").isEmpty()); }

    private static Entry approval(Conversation c) {
        for (Entry e : c.entries()) if (e.kind == Entry.Kind.APPROVAL) return e;
        throw new AssertionError("no approval");
    }

    @SuppressWarnings("unchecked")
    private JList<Object> tasks() {
        for (JList<?> l : all(panel, JList.class)) if (l.isFocusable()) return (JList<Object>) l;
        throw new AssertionError("no task list");
    }

    private void layout(Container c) {
        c.doLayout();
        for (Component k : c.getComponents()) if (k instanceof Container) layout((Container) k);
    }

    private void paint() throws Exception {
        edt(() -> {
            for (int i = 0; i < 3; i++) layout(panel);
            BufferedImage img = new BufferedImage(panel.getWidth(), panel.getHeight(), BufferedImage.TYPE_INT_RGB);
            Graphics2D g = img.createGraphics();
            try { panel.paint(g); } finally { g.dispose(); }
        });
    }

    // ------------------------------------------------------------------ writing

    @Test
    void aMessageStartsATaskAndTheAnswerIsShown() throws Exception {
        Talk t = new Talk("Merhaba, hazırım.");
        open(new FakeHost(t));
        assertTrue(shows(I18n.t("chat.ui.empty.title")));
        assertFalse(button("chat.ui.send").isEnabled(), "nothing written yet");

        write("hedefi haritala");
        untilShown("Merhaba, hazırım.");
        assertEquals(Collections.singletonList(t.c), panel.conversations());
        assertEquals("hedefi haritala", t.asked.get(0));
        edt(() -> {
            assertTrue(shows("hedefi haritala"));
            assertEquals("", input().getText());
            assertFalse(shows(I18n.t("chat.ui.empty.title")));
        });
        assertEquals("shop.test", t.c.target(), "the best target is taken without asking");
        paint();
    }

    @Test
    void withoutAModelNothingIsSentButTheFullScanStillOpens() throws Exception {
        FakeHost h = new FakeHost();
        h.problem = "Model seçilmemiş.";
        open(h);
        assertTrue(shows("Model seçilmemiş."));
        write("bir şey yap");
        edt(() -> {
            assertFalse(button("chat.ui.send").isEnabled());
            assertEquals("bir şey yap", input().getText(), "the text is kept");
        });
        assertTrue(panel.conversations().isEmpty());
        press("chat.ui.settings");
        press("chat.ui.fullscan");
        assertEquals(1, h.settings.get());
        assertEquals(1, h.fullScan.get());
        edt(() -> panel.ask("isteği incele"));
        edt(() -> assertEquals("isteği incele", input().getText()));
        assertTrue(panel.conversations().get(0).entries().isEmpty(), "ask() does not send either");
    }

    @Test
    void anAttachmentGoesIntoTheMessageAndStaysInFrontOfASuggestion() throws Exception {
        open(new FakeHost());
        edt(() -> panel.attach("@h12 "));
        edt(() -> assertEquals("@h12 ", input().getText()));
        assertEquals(1, panel.conversations().size());
        edt(() -> {
            for (JButton b : all(panel, JButton.class)) {
                if (I18n.t("chat.ui.start.review").equals(b.getAccessibleContext().getAccessibleName())) b.doClick();
            }
        });
        edt(() -> assertEquals("@h12 " + I18n.t("chat.ui.start.review.msg"), input().getText()));
    }

    @Test
    void theSlashMenuIsUsableFromTheKeyboard() throws Exception {
        open(new FakeHost());
        edt(() -> {
            input().setText("/a");
            assertTrue(all(panel, JList.class).stream().anyMatch(l -> !l.isFocusable() && visible(l) && l.getModel().getSize() == 2));
            key("chat.down");
            key("chat.enter");
            assertEquals("/auth-jwt ", input().getText());
            assertTrue(all(panel, JList.class).stream().noneMatch(l -> !l.isFocusable() && visible(l)));
        });
        assertTrue(panel.conversations().isEmpty(), "picking a command sends nothing");
    }

    // ------------------------------------------------------------------ approval

    @Test
    void approveAnswersTheTaskOnScreenAndNoOther() throws Exception {
        Talk a = new Talk(WRITE), b = new Talk(WRITE);
        open(new FakeHost(a, b));
        edt(() -> panel.ask("birinci"));
        until(() -> a.c.state() == Conversation.State.WAITING);
        edt(() -> panel.ask("ikinci"));
        until(() -> b.c.state() == Conversation.State.WAITING);
        untilCard();
        edt(() -> {
            assertTrue(shows(I18n.t("chat.ui.approval.write")));
            assertTrue(buttons("chat.ui.approval.task").isEmpty(), "a write outside a test environment is asked every time");
            assertTrue(shows("amount=1\\u202E9"), "characters that reorder text are written out");
        });
        press("chat.ui.approval.yes");
        until(() -> b.runs.get() == 1);
        assertEquals(Entry.State.APPROVED, approval(b.c).state);
        assertEquals(Entry.State.WAITING, approval(a.c).state);
        assertEquals(0, a.runs.get());
        untilShown(I18n.t("chat.ui.approval.approved") + ": PUT /limits");
        edt(() -> assertTrue(buttons("chat.ui.approval.yes").isEmpty()));
    }

    @Test
    void approvingForTheTaskAsksOnlyOnce() throws Exception {
        Talk t = new Talk(SCAN, SCAN, "bitti");
        open(new FakeHost(t));
        write("tara");
        untilCard();
        press("chat.ui.approval.task");
        untilShown("bitti");
        assertEquals(2, t.runs.get());
        assertEquals(1, t.c.entries().stream().filter(e -> e.kind == Entry.Kind.APPROVAL).count());
    }

    @Test
    void rejectRunsNothing() throws Exception {
        Talk t = new Talk(WRITE, "peki");
        open(new FakeHost(t));
        write("değiştir");
        untilCard();
        press("chat.ui.approval.no");
        untilShown("peki");
        assertEquals(0, t.runs.get());
        assertEquals(Entry.State.REJECTED, approval(t.c).state);
    }

    @Test
    void aHalfTypedInstructionSurvivesRedrawsAndIsThenSent() throws Exception {
        Talk t = new Talk(WRITE, "tamam"), other = new Talk("başka");
        open(new FakeHost(t, other));
        write("değiştir");
        untilCard();
        final JTextField[] field = new JTextField[1];
        edt(() -> {
            field[0] = all(panel, JTextField.class).stream().filter(f -> visible(f) && f.isEditable()
                    && SwingUtilities.getAncestorOfClass(JComboBox.class, f) == null).findFirst().get();
            assertFalse(button("chat.ui.approval.redirect.send").isEnabled(), "nothing to say yet");
            field[0].setText("önce GET ile");
        });
        t.c.submit("sıradaki mesaj");
        untilShown("sıradaki mesaj");
        edt(() -> {
            assertTrue(visible(field[0]), "the same field, not a new one");
            assertEquals("önce GET ile", field[0].getText());
        });

        // Another task and back, then a language switch, which rebuilds the whole screen.
        edt(() -> panel.ask("ikinci görev"));
        untilShown("başka");
        edt(() -> {
            JList<Object> l = tasks();
            l.setSelectedIndex(1 - l.getSelectedIndex());
        });
        untilCard();
        I18n.setLang("en");
        edt(panel::applyLanguage);
        edt(() -> assertTrue(all(panel, JTextField.class).stream().anyMatch(f -> f.getText().equals("önce GET ile") && visible(f))));
        press("chat.ui.approval.redirect.send");
        until(() -> approval(t.c).state == Entry.State.REJECTED);
        assertEquals("önce GET ile", approval(t.c).text);
        assertEquals(0, t.runs.get());
    }

    // ------------------------------------------------------------------ queue

    @Test
    void aMessageWaitsWhileTheAgentWorksAndRunNowTakesItNext() throws Exception {
        Talk t = new Talk();
        open(new FakeHost(t));
        write("birinci");
        until(() -> t.asked.size() == 1);
        until(() -> !buttons("chat.ui.enqueue").isEmpty());
        write("ikinci");
        write("üçüncü");
        until(() -> buttons("chat.ui.queue.now").size() == 2);
        assertEquals(1, t.asked.size(), "nothing is sent while the first is worked on");

        edt(() -> buttons("chat.ui.queue.now").get(1).doClick());
        until(() -> t.asked.size() == 2);
        assertTrue(t.asked.get(1).endsWith("üçüncü"), t.asked.get(1));
        until(() -> buttons("chat.ui.queue.now").size() == 1);
        press("chat.ui.queue.remove");
        assertTrue(t.c.queued().isEmpty());
        edt(() -> assertTrue(buttons("chat.ui.queue.now").isEmpty()));
    }

    @Test
    void afterAStopTheWaitingMessagesAreSaidToBeHeld() throws Exception {
        Talk t = new Talk();
        open(new FakeHost(t));
        write("birinci");
        until(() -> !buttons("chat.ui.stop").isEmpty());
        write("ikinci");
        press("chat.ui.stop");
        until(() -> t.c.state() == Conversation.State.IDLE);
        untilShown(I18n.t("chat.ui.queue.held"));
        until(() -> !buttons("chat.ui.send").isEmpty() && buttons("chat.ui.stop").isEmpty());
        assertEquals(1, t.c.queued().size());
    }

    @Test
    void removingTheGoalDoesNotWaitForTheWorkItStarted() throws Exception {
        Talk t = new Talk();
        open(new FakeHost(t));
        write("/goal açığı kanıtla");
        until(() -> !buttons("chat.ui.goal.remove").isEmpty() && t.asked.size() == 1);
        press("chat.ui.goal.remove");
        until(() -> t.c.state() == Conversation.State.IDLE);
        assertEquals("", t.c.goal());
        until(() -> buttons("chat.ui.goal.remove").isEmpty());
    }

    // ------------------------------------------------------------------ settings of a task

    @Test
    void aDeclinedTestEnvironmentStaysOff() throws Exception {
        FakeHost h = new FakeHost();
        open(h);
        press("chat.ui.testenv");
        assertEquals(1, h.asked.get());
        edt(() -> assertFalse(button("chat.ui.testenv").isSelected()));
        assertFalse(panel.conversations().get(0).isTestEnv());
    }

    @Test
    void theTestEnvironmentAnswerDoesNotCarryOverToAnotherTarget() throws Exception {
        FakeHost h = new FakeHost();
        h.confirm = true;
        open(h);
        press("chat.ui.testenv");
        final Conversation c = panel.conversations().get(0);
        assertTrue(c.isTestEnv());
        edt(() -> all(panel, JComboBox.class).get(0).setSelectedItem("other.test"));
        assertEquals("other.test", c.target());
        assertFalse(c.isTestEnv());
        edt(() -> {
            assertFalse(button("chat.ui.testenv").isSelected());
            assertTrue(shows(I18n.t("chat.ui.testenv.reset")));
            all(panel, JComboBox.class).get(1).setSelectedItem(AgentControl.Mode.MANUAL);
            assertTrue(shows(I18n.t("chat.ui.mode.manual.desc")));
        });
        assertEquals(AgentControl.Mode.MANUAL, c.mode());
    }

    /** The user wrote "bank.test test et" with an empty history, then browsed: the newest host was an analytics server. */
    @Test
    void browsingLaterDoesNotTurnARunningTaskToSomeOtherHost() throws Exception {
        Talk t = new Talk("Önce siteyi gez.");
        FakeHost h = new FakeHost(t);
        h.targets = Collections.emptyList();
        open(h);
        write("bankayı test et");
        untilShown("Önce siteyi gez.");
        h.targets = Arrays.asList(new TaskPanel.Target("analytics.test", null, false), new TaskPanel.Target("bank.test", null, false));
        edt(() -> {
            JComboBox<?> box = all(panel, JComboBox.class).get(0);
            for (javax.swing.event.PopupMenuListener l : box.getPopupMenuListeners()) l.popupMenuWillBecomeVisible(null);
        });
        until(() -> !panel.loadingChoices());
        assertEquals("", t.c.target(), "nobody chose that host");
    }

    // ------------------------------------------------------------------ the feed

    @Test
    void finishedToolsFoldUnlessTheUserIsReadingOne() throws Exception {
        Talk t = new Talk(READ);
        open(new FakeHost(t));
        write("oku");
        until(() -> !buttons("chat.ui.details").isEmpty());
        press("chat.ui.details");
        assertTrue(shows("GET /one HTTP/1.1"));
        edt(() -> all(panel, JComboBox.class).get(0).setSelectedItem("other.test"));
        press("chat.ui.details.repeater");
        assertEquals(Collections.singletonList("shop.test|GET /one HTTP/1.1"), host.repeater, "where it was sent, not what is selected now");

        t.replies.add("{\"say\":\"\",\"calls\":[{\"tool\":\"probe\",\"args\":{\"risk\":\"READ\"}}]}");
        untilShown(I18n.t("chat.ui.group", 2));
        edt(() -> assertTrue(shows("GET /one HTTP/1.1"), "open details stay open"));
        edt(() -> buttons("chat.ui.details.hide").get(0).doClick()); // the group's own switch comes first
        edt(() -> {
            assertFalse(shows("GET /one HTTP/1.1"));
            assertTrue(shows(I18n.t("chat.ui.group", 2)));
        });
        paint();
    }

    @Test
    void textThatLooksLikeHtmlIsShownAsText() throws Exception {
        final String evil = "<html><img src='http://evil.test/x.png'><b>kalın</b>";
        Talk t = new Talk(new JSONObject().put("say", evil).toString());
        FakeHost h = new FakeHost(t);
        h.targets = Collections.singletonList(new TaskPanel.Target(evil, null, true));
        open(h);
        write(evil);
        until(() -> all(panel, JTextArea.class).stream().filter(a -> a.getText().equals(evil) && visible(a)).count() == 2);
        paint(); // the renderers have now drawn the title and the target too
        edt(() -> {
            for (JComponent c : all(panel, JComponent.class)) {
                assertNull(c.getClientProperty(BasicHTML.propertyKey), "rendered as HTML: " + c);
            }
            JList<Object> l = tasks();
            Component row = l.getCellRenderer().getListCellRendererComponent(l, l.getModel().getElementAt(0), 0, false, false);
            boolean named = false;
            for (JLabel x : all((Container) row, JLabel.class)) {
                named |= x.getText() != null && x.getText().startsWith("<html>");
                assertNull(x.getClientProperty(BasicHTML.propertyKey));
            }
            assertTrue(named, "the task is named after its first message");
            JToolTip tip = l.createToolTip();
            tip.setTipText(evil);
            assertNull(tip.getClientProperty(BasicHTML.propertyKey));
        });
    }

    @Test
    void longTextIsCutWithANote() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < ChatPanel.MAX_CHARS + 10; i++) sb.append('a');
        String s = ChatPanel.shown(sb.toString(), true);
        assertTrue(s.endsWith(I18n.t("chat.ui.capped", 10)), s.substring(s.length() - 80));
        assertEquals("a\nb", ChatPanel.shown("a\r\nb\u202E", false));
    }

    @Test
    void disposeEndsTheConversations() throws Exception {
        Talk t = new Talk();
        open(new FakeHost(t));
        write("çalış");
        until(() -> t.asked.size() == 1);
        edt(panel::dispose);
        until(() -> t.c.state() == Conversation.State.IDLE);
        t.c.submit("yine");
        assertEquals(1, t.asked.size());
    }

    // ------------------------------------------------------------------ tasks from an earlier session

    private static Conversation done(String question, String answer) throws Exception {
        Talk t = new Talk("{\"say\":\"" + answer + "\",\"calls\":[]}");
        t.c.submit(question);
        until(() -> t.c.state() == Conversation.State.IDLE);
        Thread.sleep(5); // so that the next one is newer
        return t.c;
    }

    @Test void earlierTasksComeBackWithTheNewestInFront() throws Exception {
        Conversation a = done("eski görev", "eski yanıt"), b = done("yeni görev", "yeni yanıt");
        open(new FakeHost());
        edt(() -> panel.restore(Arrays.asList(a, b)));
        assertEquals(Arrays.asList(a, b), panel.conversations());
        edt(() -> assertTrue(shows("yeni yanıt")));
        a.rename("başka ad");
        assertTrue(host.changed.contains(a), "a restored task is saved again when it changes");
    }

    @Test void whatTheUserHasBegunIsNotPushedAside() throws Exception {
        Conversation a = done("eski görev", "eski yanıt");
        open(new FakeHost());
        edt(() -> { panel.attach("@a1 "); input().setText("yarım kalan"); panel.restore(Collections.singletonList(a)); });
        edt(() -> { assertEquals("yarım kalan", input().getText()); assertFalse(shows("eski yanıt")); });
        assertEquals(2, panel.conversations().size());
    }

    @Test void deletingATaskWithAConversationIsAskedFirst() throws Exception {
        Conversation a = done("silinecek", "yanıt");
        host = new FakeHost();
        final boolean[] yes = new boolean[1];
        final List<String> asked = new ArrayList<>();
        edt(() -> {
            panel = new ChatPanel(host) {
                @Override boolean confirmDelete(String title, boolean running) { asked.add(title + running); return yes[0]; }
            };
            panel.restore(Collections.singletonList(a));
            tasks().getActionMap().get("chat.delete").actionPerformed(null);
        });
        assertEquals(Collections.singletonList("silinecekfalse"), asked);
        assertTrue(host.deleted.isEmpty());
        yes[0] = true;
        edt(() -> tasks().getActionMap().get("chat.delete").actionPerformed(null));
        assertEquals(Collections.singletonList(a), host.deleted);
        assertTrue(panel.conversations().isEmpty());
    }

    @Test void howTheTasksAreKeptIsSaidUnderTheList() throws Exception {
        open(new FakeHost());
        edt(() -> panel.setKeepNote("şifreli saklanır", false));
        edt(() -> { assertTrue(shows("şifreli saklanır")); panel.applyLanguage(); assertTrue(shows("şifreli saklanır")); });
    }

    // ------------------------------------------------------------------ is it working or done

    @Test
    void theScreenSaysWhetherItWorksWaitsOrIsDone() throws Exception {
        Talk t = new Talk();
        open(new FakeHost(t));
        assertFalse(shows("Çalışıyor"));
        write("bak");
        untilShown("Çalışıyor · 1. adım");
        edt(() -> assertTrue(shows("model yanıtlıyor")));
        t.replies.add(WRITE);
        untilShown(I18n.t("chat.ui.status.waiting"));
        press("chat.ui.approval.no");
        untilShown("Çalışıyor · 2. adım");
        t.replies.add("Yazma denenmedi.");
        untilShown("Bitti, sıra sende · 2 adım");
        edt(() -> {
            assertFalse(shows("Çalışıyor"));
            assertTrue(buttons("chat.ui.goon").isEmpty(), "nothing to go on with");
        });
        paint();
    }

    @Test
    void atTheStepLimitOnePressGoesOn() throws Exception {
        Talk t = new Talk();
        for (int i = 0; i < 40; i++) t.replies.add("{\"say\":\"\",\"calls\":[{\"tool\":\"probe\",\"args\":{\"risk\":\"READ\",\"n\":" + i + "}}]}");
        t.replies.add("Özet.");
        open(new FakeHost(t));
        write("bak");
        untilShown(I18n.t("chat.ui.status.limit"));
        press("chat.ui.goon");
        until(() -> t.asked.get(t.asked.size() - 1).contains("devam et"));
        t.replies.add("Bitti.");
        untilShown(I18n.t("chat.ui.status.done"));
    }

    @Test
    void searchesThatFoundNothingAreNotShownAsDone() throws Exception {
        Talk t = new Talk();
        for (int i = 0; i < 6; i++) t.replies.add("{\"say\":\"\",\"calls\":[{\"tool\":\"probe\",\"args\":{\"risk\":\"NONE\",\"empty\":true,\"n\":" + i + "}}]}");
        t.replies.add("Özet.");
        open(new FakeHost(t));
        write("bak");
        untilShown(I18n.t("chat.ui.status.stuck"));
        edt(() -> {
            assertFalse(shows(I18n.t("chat.ui.status.done")));
            assertEquals(1, buttons("chat.ui.goon").size());
        });
    }
}
