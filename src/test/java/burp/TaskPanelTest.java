package burp;

import burp.i18n.I18n;
import burp.report.ReproExporter;
import burp.report.ReproStep;
import burp.task.ScanTask;
import burp.task.StepExecutor;
import burp.task.StepOutcome;
import burp.task.TaskBoard;
import burp.task.TaskContext;
import burp.task.TaskListener;
import burp.task.TaskOptions;
import burp.task.TaskStep;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import javax.swing.*;
import javax.swing.plaf.basic.BasicHTML;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The task screen itself, built without a window: what it lets the user start, what it refuses to start,
 * and that text coming from the target is shown as text.
 */
class TaskPanelTest {

    @BeforeAll
    static void noDisplayNeeded() {
        System.setProperty("java.awt.headless", "true");
        I18n.setLang("tr");
        ScanLogger.get().setEnabled(false); // a test run must not write into the user's scan log
    }

    /** A request that is only ever passed around, never read. */
    private static IHttpRequestResponse seed() {
        return (IHttpRequestResponse) java.lang.reflect.Proxy.newProxyInstance(
                TaskPanelTest.class.getClassLoader(), new Class<?>[]{IHttpRequestResponse.class},
                (proxy, method, args) -> null);
    }

    /** A scripted extension behind the screen. */
    private static class FakeHost implements TaskPanel.Host {
        final List<TaskPanel.Target> targets = new ArrayList<>();
        volatile CountDownLatch asked = new CountDownLatch(1);
        TaskPanel.Facts facts = new TaskPanel.Facts(2, 0, "yerel · test-model", false);
        /** What prepare() answers; null = the user declined a confirmation. */
        volatile StepExecutor executor = (step, ctx, l) -> StepOutcome.done("ok", null);
        final AtomicInteger prepared = new AtomicInteger();
        final AtomicReference<Boolean> lastTestEnv = new AtomicReference<>();
        final AtomicInteger openedFindings = new AtomicInteger();

        @Override public List<TaskPanel.Target> targets() {
            try {
                return new ArrayList<>(targets);
            } finally {
                asked.countDown();
            }
        }

        @Override public TaskPanel.Facts facts() { return facts; }

        @Override public ScanTask prepare(TaskPanel.Target target, boolean testEnv, TaskListener listener) {
            prepared.incrementAndGet();
            lastTestEnv.set(testEnv);
            StepExecutor ex = executor;
            if (ex == null) return null;
            return new ScanTask(new TaskContext(target.seed, new TaskOptions(testEnv, true, false)), ex, listener, null);
        }

        @Override public void openFindings() { openedFindings.incrementAndGet(); }

        final List<Finding> sentToRepeater = new CopyOnWriteArrayList<>();
        volatile int repeaterTabs = 3;
        final List<String> copied = new CopyOnWriteArrayList<>();
        final List<Finding> askedFalsePositive = new CopyOnWriteArrayList<>();
        /** What the user answers to the false-positive confirmation. */
        volatile boolean confirmFalsePositive = true;

        @Override public int sendToRepeater(Finding finding) {
            sentToRepeater.add(finding);
            return repeaterTabs;
        }

        @Override public void copyToClipboard(String text) { copied.add(text); }

        @Override public boolean markFalsePositive(Finding finding) {
            askedFalsePositive.add(finding);
            if (confirmFalsePositive) finding.setFalsePositive(true); // what the Findings tab's marking does
            return confirmFalsePositive;
        }

        @Override public void openIdentities() { }

        @Override public void openSettings() { }
    }

    // ------------------------------------------------------------------ helpers

    private static TaskPanel onEdt(final FakeHost host) throws Exception {
        final AtomicReference<TaskPanel> ref = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            TaskPanel p = new TaskPanel(host);
            p.setSize(1100, 720);
            ref.set(p);
        });
        assertTrue(host.asked.await(5, TimeUnit.SECONDS), "the screen never asked for targets");
        awaitTargets(ref.get());
        return ref.get();
    }

    /** The answer of a condition that reads Swing state, taken on the event thread. */
    private static boolean onEdtIs(final java.util.function.BooleanSupplier cond) throws Exception {
        final boolean[] out = new boolean[1];
        SwingUtilities.invokeAndWait(() -> out[0] = cond.getAsBoolean());
        return out[0];
    }

    /**
     * The fetched target list has reached the screen. "The host was asked" is not enough: the loader thread
     * posts its result to the event thread only after the host has answered.
     */
    private static void awaitTargets(final TaskPanel p) throws Exception {
        long deadline = System.currentTimeMillis() + 10000;
        while (onEdtIs(p::loadingTargets) && System.currentTimeMillis() < deadline) Thread.sleep(5);
        assertFalse(onEdtIs(p::loadingTargets), "the target list never reached the screen");
        flush();
    }

    /** Let everything queued on the EDT happen. */
    private static void flush() throws Exception {
        SwingUtilities.invokeAndWait(() -> { });
        SwingUtilities.invokeAndWait(() -> { });
    }

    private static void edt(Runnable r) throws Exception { SwingUtilities.invokeAndWait(r); }

    /** Lay the whole tree out as it would be on screen (there is no window in a headless test). */
    private static void layoutTree(Container c) {
        c.doLayout();
        for (Component child : c.getComponents()) {
            if (child instanceof Container) layoutTree((Container) child);
        }
    }

    private static <T extends Component> List<T> all(Container root, Class<T> type) {
        List<T> out = new ArrayList<>();
        collect(root, type, out);
        return out;
    }

    private static <T extends Component> void collect(Container root, Class<T> type, List<T> out) {
        for (Component c : root.getComponents()) {
            if (type.isInstance(c)) out.add(type.cast(c));
            if (c instanceof Container) collect((Container) c, type, out);
        }
    }

    private static AbstractButton button(Container root, String textKey) {
        String text = I18n.t(textKey);
        for (AbstractButton b : all(root, AbstractButton.class)) {
            if (text.equals(b.getText())) return b;
        }
        throw new AssertionError("no button \"" + text + "\"");
    }

    private static boolean showsText(Container root, String text) {
        for (JLabel l : all(root, JLabel.class)) {
            if (l.isShowing() || l.isVisible()) {
                if (l.getText() != null && l.getText().contains(text) && visibleChain(l)) return true;
            }
        }
        for (JTextArea a : all(root, JTextArea.class)) {
            if (a.getText() != null && a.getText().contains(text) && visibleChain(a)) return true;
        }
        return false;
    }

    /** Visible, and so is every parent (a hidden card's children still say isVisible() = true). */
    private static boolean visibleChain(Component c) {
        for (Component x = c; x != null; x = x.getParent()) {
            if (!x.isVisible()) return false;
        }
        return true;
    }

    /** The finished task has been DRAWN (the board finishing is one step earlier, on the worker thread). */
    private static void waitFinished(final TaskPanel p) throws Exception {
        long deadline = System.currentTimeMillis() + 10000;
        while (!onEdtIs(() -> p.drawnPhase() == TaskBoard.Phase.FINISHED) && System.currentTimeMillis() < deadline) {
            Thread.sleep(5);
        }
        assertEquals(TaskBoard.Phase.FINISHED, p.board().phase(), "the task did not finish in time");
        assertTrue(onEdtIs(() -> p.drawnPhase() == TaskBoard.Phase.FINISHED), "the finished task was never drawn");
        flush();
    }

    private static void layout(Container c) {
        c.doLayout();
        for (Component k : c.getComponents()) if (k instanceof Container) layout((Container) k);
    }

    private static void paint(final TaskPanel p) throws Exception {
        edt(() -> {
            layout(p);
            layout(p); // wrapped text settles its height on the second pass
            BufferedImage img = new BufferedImage(p.getWidth(), p.getHeight(), BufferedImage.TYPE_INT_RGB);
            Graphics2D g = img.createGraphics();
            try {
                p.paint(g);
            } finally {
                g.dispose();
            }
        });
    }

    // ------------------------------------------------------------------ the start card

    @Test
    void withNothingInTheProxyHistoryThereIsNothingToStart() throws Exception {
        FakeHost host = new FakeHost();
        TaskPanel p = onEdt(host);

        assertFalse(button(p, "task.ui.start").isEnabled());
        assertTrue(showsText(p, I18n.t("task.ui.target.empty")));
        paint(p);
    }

    @Test
    void aTargetMakesTheTaskStartableAndThePlanIsShownBeforeAnythingRuns() throws Exception {
        FakeHost host = new FakeHost();
        host.targets.add(new TaskPanel.Target("shop.test", seed(), true));
        TaskPanel p = onEdt(host);

        assertTrue(button(p, "task.ui.start").isEnabled());
        for (TaskStep s : Arrays.asList(TaskStep.PREPARE, TaskStep.CRAWL, TaskStep.SURFACE, TaskStep.MATRIX, TaskStep.ACCESS, TaskStep.AGENT)) {
            assertTrue(showsText(p, I18n.t(s.labelKey())), "plan does not list " + s);
        }
        assertEquals(0, host.prepared.get(), "nothing may be prepared before Start is pressed");
        paint(p);
    }

    @Test
    void withoutAnAiModelTheCardSaysTheAgentStepWillNotRun() throws Exception {
        FakeHost host = new FakeHost();
        host.facts = new TaskPanel.Facts(2, 0, null, false);
        host.targets.add(new TaskPanel.Target("shop.test", seed(), true));
        TaskPanel p = onEdt(host);

        assertTrue(showsText(p, I18n.t("task.skip.noAi.plan")));
        assertTrue(showsText(p, I18n.t("task.ui.facts.noAi")));
    }

    @Test
    void withNoSavedAccountTheCardSaysWhereSessionsComeFromAndWhatCrossAccountTestingNeeds() throws Exception {
        FakeHost host = new FakeHost();
        host.facts = new TaskPanel.Facts(0, 0, "yerel · m", false);
        host.targets.add(new TaskPanel.Target("shop.test", seed(), true));
        TaskPanel p = onEdt(host);
        // The task still collects sessions from Proxy history, so the card must not claim "anonymous only".
        String shown = I18n.t("task.ui.facts.noIdentity");
        assertTrue(shown.contains("Proxy"), shown);
        assertTrue(showsText(p, shown));
    }

    @Test
    void theLinkBesideAFactIsNeverPushedOutOfItsRowHoweverLongTheSentence() throws Exception {
        for (String lang : new String[] {"tr", "en"}) {
            I18n.setLang(lang);
            try {
                FakeHost host = new FakeHost();
                // A model name is free text and can be any length: far longer than the card is wide.
                StringBuilder longModel = new StringBuilder("yerel · ");
                for (int i = 0; i < 30; i++) longModel.append("cok-uzun-model-adi-");
                host.facts = new TaskPanel.Facts(0, 0, longModel.toString(), false);
                host.targets.add(new TaskPanel.Target("shop.test", seed(), true));
                TaskPanel p = onEdt(host);
                edt(() -> layoutTree(p));

                for (String key : new String[] {"task.ui.link.identities", "task.ui.link.settings"}) {
                    AbstractButton link = button(p, key);
                    Container row = link.getParent();
                    assertTrue(link.getWidth() >= link.getPreferredSize().width,
                            lang + ": link is squeezed: " + link.getText());
                    assertTrue(link.getX() >= 0 && link.getX() + link.getWidth() <= row.getWidth(),
                            lang + ": link sticks out sideways: " + link.getText());
                    assertTrue(link.getY() >= 0 && link.getY() + link.getHeight() <= row.getHeight(),
                            lang + ": link wrapped out of its row: " + link.getText());
                }
            } finally {
                I18n.setLang("tr");
            }
        }
    }

    @Test
    void withOneSavedAccountTheCardSaysASecondAccountIsNeeded() throws Exception {
        FakeHost host = new FakeHost();
        host.facts = new TaskPanel.Facts(1, 0, "yerel · m", false);
        host.targets.add(new TaskPanel.Target("shop.test", seed(), true));
        TaskPanel p = onEdt(host);
        assertTrue(showsText(p, I18n.t("task.ui.facts.oneIdentity")));
    }

    @Test
    void aHostOutsideBurpScopeIsFlaggedOnTheCard() throws Exception {
        FakeHost host = new FakeHost();
        host.targets.add(new TaskPanel.Target("partner.example", seed(), false));
        TaskPanel p = onEdt(host);
        assertTrue(showsText(p, I18n.t("task.ui.target.outOfScope")));
    }

    // ------------------------------------------------------------------ permission

    @Test
    void aTaskIsReadOnlyUnlessTheUserPicksTheTestEnvironment() throws Exception {
        FakeHost host = new FakeHost();
        host.targets.add(new TaskPanel.Target("shop.test", seed(), true));
        final TaskPanel p = onEdt(host);

        edt(() -> button(p, "task.ui.start").doClick());
        waitFinished(p);
        assertEquals(Boolean.FALSE, host.lastTestEnv.get());
        assertFalse(p.board().testEnv());
    }

    @Test
    void pickingTheTestEnvironmentIsPassedOnAndShownInTheHeader() throws Exception {
        FakeHost host = new FakeHost();
        host.targets.add(new TaskPanel.Target("shop.test", seed(), true));
        final TaskPanel p = onEdt(host);

        edt(() -> {
            button(p, "task.ui.mode.testenv").setSelected(true);
            button(p, "task.ui.start").doClick();
        });
        waitFinished(p);
        assertEquals(Boolean.TRUE, host.lastTestEnv.get());
        assertTrue(p.board().testEnv());
    }

    @Test
    void whenAConfirmationIsDeclinedNothingStartsAndTheCardStays() throws Exception {
        FakeHost host = new FakeHost();
        host.targets.add(new TaskPanel.Target("shop.test", seed(), true));
        host.executor = null; // prepare() answers null: the user said no
        final TaskPanel p = onEdt(host);

        edt(() -> button(p, "task.ui.start").doClick());
        flush();

        assertEquals(1, host.prepared.get());
        assertEquals(TaskBoard.Phase.IDLE, p.board().phase());
        assertFalse(p.isTaskRunning());
        assertTrue(button(p, "task.ui.start").isEnabled());
    }

    @Test
    void aSecondTaskCannotBeOfferedWhileOneIsRunning() throws Exception {
        final CountDownLatch release = new CountDownLatch(1);
        FakeHost host = new FakeHost();
        host.targets.add(new TaskPanel.Target("shop.test", seed(), true));
        host.executor = (step, ctx, l) -> { release.await(5, TimeUnit.SECONDS); return StepOutcome.done("ok", null); };
        final TaskPanel p = onEdt(host);

        edt(() -> button(p, "task.ui.start").doClick());
        final AtomicReference<Boolean> offered = new AtomicReference<>();
        edt(() -> offered.set(p.offer(new TaskPanel.Target("other.test", seed(), true))));
        try {
            assertEquals(Boolean.FALSE, offered.get());
            assertEquals("shop.test", p.board().target());
            assertEquals(TaskBoard.Phase.RUNNING, p.board().phase());
        } finally {
            release.countDown();
        }
        waitFinished(p);
    }

    // ------------------------------------------------------------------ running and finished

    @Test
    void aFinishedTaskShowsEveryStepItsFindingsAndOffersANewTask() throws Exception {
        final Finding sure = new Finding("BOLA (Ground-Truth)", "High", 0.98, "d", "http://shop.test/api/orders/41", "e", "x", "r");
        final Finding lead = new Finding("Horizontal BOLA", "Medium", 0.5, "d", "http://shop.test/api/invoices/7", "e", "x", "r");
        lead.setNeedsReview(true);
        FakeHost host = new FakeHost();
        host.targets.add(new TaskPanel.Target("shop.test", seed(), true));
        host.executor = (step, ctx, l) -> {
            l.siteLog("çalışıyor: " + step);
            return step == TaskStep.ACCESS
                    ? StepOutcome.done("1 doğrulandı · 1 incele", Arrays.asList(sure, lead))
                    : StepOutcome.done("tamam", null);
        };
        final TaskPanel p = onEdt(host);

        edt(() -> button(p, "task.ui.start").doClick());
        waitFinished(p);
        paint(p);

        assertTrue(showsText(p, "shop.test"));
        assertTrue(showsText(p, I18n.t("task.ui.state.done")));
        assertTrue(showsText(p, I18n.t("task.ui.findings.confirmed", 1)));
        assertTrue(showsText(p, I18n.t("task.ui.findings.review", 1)));
        assertTrue(button(p, "task.ui.newTask").isVisible());
        assertFalse(button(p, "task.ui.stop").isVisible());
        @SuppressWarnings("rawtypes")
        List<JList> lists = all(p, JList.class);
        assertEquals(1, lists.size());
        assertEquals(2, lists.get(0).getModel().getSize());
    }

    @Test
    void aTaskWhoseStepFailedDoesNotClaimThatNothingWasFound() throws Exception {
        FakeHost host = new FakeHost();
        host.targets.add(new TaskPanel.Target("shop.test", seed(), true));
        host.executor = (step, ctx, l) -> {
            if (step == TaskStep.AGENT) throw new IllegalStateException("model unreachable");
            return StepOutcome.done("tamam", null);
        };
        final TaskPanel p = onEdt(host);

        edt(() -> button(p, "task.ui.start").doClick());
        waitFinished(p);
        paint(p);

        assertTrue(showsText(p, I18n.t("task.ui.state.failed", 1)));
        assertTrue(showsText(p, I18n.t("task.ui.findings.none.partial")));
        assertFalse(showsText(p, I18n.t("task.ui.findings.none.done")));
    }

    @Test
    void stopIsPassedToTheTaskAndTheScreenSaysItWasStopped() throws Exception {
        final CountDownLatch inStep = new CountDownLatch(1);
        FakeHost host = new FakeHost();
        host.targets.add(new TaskPanel.Target("shop.test", seed(), true));
        host.executor = (step, ctx, l) -> {
            inStep.countDown();
            long deadline = System.currentTimeMillis() + 5000;
            while (!l.isAborted() && System.currentTimeMillis() < deadline) Thread.sleep(5);
            return StepOutcome.done("yarım", null);
        };
        final TaskPanel p = onEdt(host);

        edt(() -> button(p, "task.ui.start").doClick());
        assertTrue(inStep.await(5, TimeUnit.SECONDS));
        flush();
        edt(() -> button(p, "task.ui.stop").doClick());
        waitFinished(p);

        assertTrue(p.board().wasStopped());
        assertTrue(showsText(p, I18n.t("task.ui.state.stopped")));
        assertTrue(showsText(p, I18n.t("task.ui.state.notRun", 5)));
    }

    @Test
    void afterATaskTheUserCanGoBackToTheStartCard() throws Exception {
        FakeHost host = new FakeHost();
        host.targets.add(new TaskPanel.Target("shop.test", seed(), true));
        final TaskPanel p = onEdt(host);
        edt(() -> button(p, "task.ui.start").doClick());
        waitFinished(p);

        host.asked = new CountDownLatch(1);
        edt(() -> button(p, "task.ui.newTask").doClick());
        assertTrue(host.asked.await(5, TimeUnit.SECONDS));
        awaitTargets(p);

        assertEquals(TaskBoard.Phase.IDLE, p.board().phase());
        assertTrue(button(p, "task.ui.start").isEnabled());
    }

    // ------------------------------------------------------------------ the finding detail

    private static final String[] DETAIL_KEYS = {
            "task.ui.ev.why", "task.ui.ev.owner", "task.ui.ev.other", "task.ui.ev.control", "task.ui.ev.evidence",
            "task.ui.ev.none", "task.ui.ev.noResponse", "task.ui.ev.emptyBody", "task.ui.ev.more",
            "task.ui.act.repeater", "task.ui.act.curl", "task.ui.act.curl.none", "task.ui.act.note",
            "task.ui.act.fp", "task.ui.act.fp.tip", "task.ui.act.close", "task.ui.act.sent",
            "task.ui.act.nothingToSend", "task.ui.act.copied.curl", "task.ui.act.copied.note", "task.ui.act.failed"};

    private static byte[] bytes(String s) { return s.getBytes(java.nio.charset.StandardCharsets.UTF_8); }

    /** An IDOR the verifier proved with the owner / other account / unauthenticated triple. */
    private static Finding provenBola() {
        Finding f = new Finding("BOLA (Ground-Truth)", "High", 0.98, "Another account reads order 41.",
                "https://shop.test/api/orders/41", "owner field differs: alice vs bob", "x", "r");
        f.addVerificationStep("Tekrar-üretim kontrolü: sonuç aynı (kararlı).");
        byte[] own = bytes("GET /api/orders/41 HTTP/1.1\r\nHost: shop.test\r\nCookie: sid=ALICE-SESSION\r\n\r\n");
        byte[] atk = bytes("GET /api/orders/41 HTTP/1.1\r\nHost: shop.test\r\nCookie: sid=BOB-SESSION\r\n\r\n");
        byte[] pub = bytes("GET /api/orders/41 HTTP/1.1\r\nHost: shop.test\r\n\r\n");
        f.addReproStep(ReproStep.own(own, bytes("HTTP/1.1 200 OK\r\nSet-Cookie: sid=FRESH-SECRET\r\n\r\n{\"order\":41,\"owner\":\"alice\"}"),
                "shop.test", 443, true, "41"));
        f.addReproStep(ReproStep.attack(atk, bytes("HTTP/1.1 200 OK\r\n\r\n{\"order\":41,\"owner\":\"alice\",\"leak\":\"by-bob\"}"),
                "shop.test", 443, true, "41 → bob"));
        f.addReproStep(ReproStep.publicProbe(pub, bytes("HTTP/1.1 401 Unauthorized\r\n\r\n{\"error\":\"login\"}"),
                "shop.test", 443, true, ""));
        return f;
    }

    /** A lead that carries only a sentence of evidence, no recorded exchanges. */
    private static Finding textOnlyLead() {
        Finding f = new Finding("Horizontal BOLA", "Medium", 0.5, "d", "https://shop.test/api/invoices/7",
                "invoice 7 answered 200 for a second account", "x", "r");
        f.setNeedsReview(true);
        return f;
    }

    /** A finished task whose access step reported {@code findings}. */
    private static TaskPanel finishedWith(FakeHost host, final Finding... findings) throws Exception {
        host.targets.add(new TaskPanel.Target("shop.test", seed(), true));
        host.executor = (step, ctx, l) -> step == TaskStep.ACCESS
                ? StepOutcome.done("bulgular", Arrays.asList(findings))
                : StepOutcome.done("tamam", null);
        final TaskPanel p = onEdt(host);
        edt(() -> button(p, "task.ui.start").doClick());
        waitFinished(p);
        return p;
    }

    @SuppressWarnings("unchecked")
    private static JList<Object> shelf(TaskPanel p) { return all(p, JList.class).get(0); }

    private static void select(TaskPanel p, int index) throws Exception {
        final JList<Object> list = shelf(p);
        edt(() -> list.setSelectedIndex(index));
        flush();
        paint(p);
    }

    /** Section titles are drawn in upper case by the screen language's rules. */
    private static String title(String key) { return I18n.t(key).toUpperCase(new Locale("tr", "TR")); }

    private static boolean shown(Container root, String key) {
        for (AbstractButton b : all(root, AbstractButton.class)) {
            if (I18n.t(key).equals(b.getText())) return visibleChain(b);
        }
        return false;
    }

    @Test
    void withNothingSelectedTheShelfShowsNothingMoreThanTheList() throws Exception {
        FakeHost host = new FakeHost();
        TaskPanel p = finishedWith(host, provenBola(), textOnlyLead());
        paint(p);

        assertEquals(-1, shelf(p).getSelectedIndex());
        for (String key : new String[]{"task.ui.act.repeater", "task.ui.act.curl", "task.ui.act.note",
                "task.ui.act.fp", "task.ui.act.close"}) {
            assertFalse(shown(p, key), "shown without a selection: " + key);
        }
        assertFalse(showsText(p, title("task.ui.ev.owner")));
        assertFalse(showsText(p, "by-bob"));

        // Selecting and then closing returns to exactly that.
        select(p, 0);
        assertTrue(shown(p, "task.ui.act.repeater"));
        edt(() -> button(p, "task.ui.act.close").doClick());
        flush();
        assertEquals(-1, shelf(p).getSelectedIndex());
        assertFalse(shown(p, "task.ui.act.repeater"));
        assertFalse(showsText(p, "by-bob"));
    }

    @Test
    void selectingAProvenFindingShowsWhatTheOwnerTheOtherAccountAndTheControlGot() throws Exception {
        FakeHost host = new FakeHost();
        TaskPanel p = finishedWith(host, provenBola(), textOnlyLead());
        select(p, 0);

        assertTrue(showsText(p, title("task.ui.ev.owner")));
        assertTrue(showsText(p, title("task.ui.ev.other")));
        assertTrue(showsText(p, title("task.ui.ev.control")));
        assertTrue(showsText(p, "\"owner\":\"alice\"}"), "the owner's answer");
        assertTrue(showsText(p, "by-bob"), "the other account's answer");
        assertTrue(showsText(p, "HTTP/1.1 401 Unauthorized"), "the control's status");
        assertTrue(showsText(p, "owner field differs"), "the evidence sentence");
        assertTrue(showsText(p, "kararlı"), "how it was verified");
        assertTrue(showsText(p, "https://shop.test/api/orders/41"));
        // Response headers stay out of the screen: a Set-Cookie value is a live credential.
        assertFalse(showsText(p, "FRESH-SECRET"));
        assertTrue(button(p, "task.ui.act.curl").isEnabled());
    }

    @Test
    void aFindingWithOnlyAnEvidenceSentenceShowsThatSentence() throws Exception {
        FakeHost host = new FakeHost();
        TaskPanel p = finishedWith(host, provenBola(), textOnlyLead());
        select(p, 1);

        assertTrue(showsText(p, "invoice 7 answered 200 for a second account"));
        assertFalse(showsText(p, title("task.ui.ev.owner")), "no triple to show");
        assertFalse(showsText(p, "by-bob"), "nothing left over from another finding");
        assertFalse(button(p, "task.ui.act.curl").isEnabled(), "no bundle, no curl");
        assertEquals(I18n.t("task.ui.act.curl.none"), button(p, "task.ui.act.curl").getToolTipText());
    }

    @Test
    void eachActionReachesTheHostWithTheSelectedFindingAndTheExpectedText() throws Exception {
        final Finding bola = provenBola();
        final Finding lead = textOnlyLead();
        FakeHost host = new FakeHost();
        final TaskPanel p = finishedWith(host, bola, lead);
        select(p, 0);

        edt(() -> button(p, "task.ui.act.repeater").doClick());
        assertEquals(Collections.singletonList(bola), host.sentToRepeater);
        assertTrue(showsText(p, I18n.t("task.ui.act.sent", 3)));

        edt(() -> button(p, "task.ui.act.curl").doClick());
        assertEquals(1, host.copied.size());
        assertEquals(ReproExporter.toCurl(bola.getReproSteps()), host.copied.get(0));
        assertTrue(showsText(p, I18n.t("task.ui.act.copied.curl")));

        edt(() -> button(p, "task.ui.act.note").doClick());
        assertEquals(2, host.copied.size());
        String note = host.copied.get(1);
        assertEquals(PoCGenerator.buildReproductionNote(bola, null), note);
        assertFalse(note.contains("BOB-SESSION"), "the note carries no live session");

        // The other finding: the actions follow the selection.
        select(p, 1);
        host.repeaterTabs = 0;
        edt(() -> button(p, "task.ui.act.repeater").doClick());
        assertSame(lead, host.sentToRepeater.get(1));
        assertTrue(showsText(p, I18n.t("task.ui.act.nothingToSend")));
        edt(() -> button(p, "task.ui.act.curl").doClick()); // disabled: does nothing
        assertEquals(2, host.copied.size());
        assertTrue(host.askedFalsePositive.isEmpty(), "nothing was marked along the way");
    }

    @Test
    void aFalsePositiveMarkTakesTheFindingOffTheShelfAndItsCounter() throws Exception {
        final Finding bola = provenBola();
        final Finding lead = textOnlyLead();
        FakeHost host = new FakeHost();
        final TaskPanel p = finishedWith(host, bola, lead);
        assertTrue(showsText(p, I18n.t("task.ui.findings.confirmed", 1)));

        // Declined: nothing changes.
        select(p, 0);
        host.confirmFalsePositive = false;
        edt(() -> button(p, "task.ui.act.fp").doClick());
        flush();
        assertEquals(Collections.singletonList(bola), host.askedFalsePositive);
        assertEquals(2, shelf(p).getModel().getSize());
        assertEquals(0, shelf(p).getSelectedIndex(), "still the finding being read");
        assertTrue(showsText(p, I18n.t("task.ui.findings.confirmed", 1)));

        // Confirmed: gone from the shelf, its counter, and the detail.
        host.confirmFalsePositive = true;
        edt(() -> button(p, "task.ui.act.fp").doClick());
        flush();
        paint(p);
        assertSame(bola, host.askedFalsePositive.get(1));
        assertTrue(p.board().confirmed().isEmpty());
        assertEquals(Collections.singletonList(lead), p.board().review());
        assertEquals(1, shelf(p).getModel().getSize());
        assertTrue(showsText(p, I18n.t("task.ui.findings.confirmed", 0)));
        assertTrue(showsText(p, I18n.t("task.ui.findings.review", 1)));
        assertEquals(-1, shelf(p).getSelectedIndex());
        assertFalse(shown(p, "task.ui.act.fp"), "the detail of a finding that is gone is not shown");
        assertFalse(showsText(p, "by-bob"));
    }

    @Test
    void theFindingBeingReadStaysSelectedWhenTheShelfChangesAroundIt() throws Exception {
        final Finding bola = provenBola();
        final Finding lead = textOnlyLead();
        FakeHost host = new FakeHost();
        final TaskPanel p = finishedWith(host, bola, lead);
        select(p, 1);
        assertTrue(showsText(p, "invoice 7 answered"));

        p.board().dismiss(bola); // the list is refilled
        flush();
        assertEquals(1, shelf(p).getModel().getSize());
        assertEquals(0, shelf(p).getSelectedIndex());
        assertTrue(showsText(p, "invoice 7 answered"), "the detail stays open on the same finding");
    }

    @Test
    void everyDetailLabelExistsInBothLanguages() {
        try {
            for (String key : DETAIL_KEYS) {
                I18n.setLang("tr");
                String tr = I18n.t(key);
                I18n.setLang("en");
                String en = I18n.t(key);
                assertNotEquals(key, tr, "no Turkish text: " + key);
                assertNotEquals(key, en, "no English text: " + key);
                assertNotEquals(tr, en, "not translated: " + key);
            }
        } finally {
            I18n.setLang("tr");
        }
    }

    @Test
    void anAnswerIsShownAsItsStatusAndBodyWithoutItsHeaders() {
        String[] sb = TaskPanel.statusAndBody("HTTP/1.1 200 OK\r\nSet-Cookie: sid=S3CRET\r\n\r\n{\"a\":1}");
        assertEquals("HTTP/1.1 200 OK", sb[0]);
        assertEquals("{\"a\":1}", sb[1]);
        sb = TaskPanel.statusAndBody("{\"just\":\"a body\"}");
        assertEquals("", sb[0]);
        assertEquals("{\"just\":\"a body\"}", sb[1]);
        assertEquals(I18n.t("task.ui.ev.noResponse"), TaskPanel.statusAndBody(null)[1]);
        assertEquals(I18n.t("task.ui.ev.emptyBody"), TaskPanel.statusAndBody("HTTP/1.1 204 No Content\r\n\r\n")[1]);
    }

    @Test
    void recordedResponsesWithoutABundleStillMakeATripleButOneAnswerAloneDoesNot() {
        Finding f = new Finding("IDOR", "High", 0.9, "d", "https://shop.test/a/1", "e", "x", "r");
        f.setHttpResponse("{\"owner\":\"alice\"}");
        assertTrue(TaskPanel.triple(f).isEmpty());
        f.setControlResponse("{\"error\":\"not found\"}");
        List<TaskPanel.Pane> panes = TaskPanel.triple(f);
        assertEquals(2, panes.size());
        assertEquals(I18n.t("task.ui.ev.other"), panes.get(0).title);
        assertEquals(I18n.t("task.ui.ev.control"), panes.get(1).title);
    }

    // ------------------------------------------------------------------ text from outside is text

    @Test
    void textFromTheTargetOrTheModelIsNeverRenderedAsHtml() throws Exception {
        final String hostile = "<html><img src=\"http://attacker.example/x.png\"><b>BOLD</b>";
        final Finding f = new Finding(hostile, "High", 0.9, hostile, hostile, hostile, "x", "r");
        f.addVerificationStep(hostile);
        byte[] req = ("GET /api/orders/41 HTTP/1.1\r\nHost: shop.test\r\n\r\n").getBytes("UTF-8");
        byte[] resp = ("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + hostile).getBytes("UTF-8");
        f.addReproStep(ReproStep.own(req, resp, "shop.test", 443, true, hostile));
        f.addReproStep(ReproStep.attack(req, resp, "shop.test", 443, true, hostile));
        f.addReproStep(ReproStep.publicProbe(req, resp, "shop.test", 443, true, hostile));
        final Finding plain = new Finding("BOLA", "High", 0.9, "d", "http://shop.test/a", hostile, "x", "r");
        FakeHost host = new FakeHost();
        host.targets.add(new TaskPanel.Target(hostile, seed(), true));
        host.executor = (step, ctx, l) -> {
            l.siteLog(hostile);
            l.siteStatus(hostile);
            return StepOutcome.done(hostile, Arrays.asList(f, plain));
        };
        final TaskPanel p = onEdt(host);

        edt(() -> button(p, "task.ui.start").doClick());
        waitFinished(p);
        @SuppressWarnings("unchecked")
        final JList<Object> shelf = all(p, JList.class).get(0);
        // The selected finding's detail carries the target's and the model's words too: open it — first the
        // finding with the evidence triple, then the one whose evidence is only text.
        edt(() -> shelf.setSelectedIndex(0));
        flush();
        paint(p);
        assertTrue(textAreaHolds(p, hostile), "the triple should show the target's answer literally");
        assertNoHtml(p);
        edt(() -> shelf.setSelectedIndex(1));
        flush();
        paint(p);
        assertTrue(textAreaHolds(p, hostile), "the evidence text should be shown literally");

        assertNoHtml(p);

        // The findings shelf draws through a renderer that is not in the component tree: check it too.
        @SuppressWarnings("unchecked")
        final JList<Object> list = all(p, JList.class).get(0);
        edt(() -> {
            Component cell = list.getCellRenderer().getListCellRendererComponent(list, list.getModel().getElementAt(0), 0, false, false);
            for (JLabel l : all((Container) cell, JLabel.class)) {
                assertNull(l.getClientProperty(BasicHTML.propertyKey), "finding cell rendered as HTML");
            }
        });
    }

    /** Swing turns a label into an HTML view when its text starts with <html>; none may exist here. */
    private static void assertNoHtml(TaskPanel p) {
        int carrying = 0;
        for (JLabel l : all(p, JLabel.class)) {
            assertNull(l.getClientProperty(BasicHTML.propertyKey), "label rendered as HTML: " + l.getText());
            if (l.getText() != null && l.getText().contains("attacker.example")) carrying++;
        }
        assertTrue(carrying > 0, "the hostile text should be on screen, as text");
        for (JEditorPane e : all(p, JEditorPane.class)) fail("an HTML-capable pane is on the screen: " + e);
    }

    private static boolean textAreaHolds(Container root, String text) {
        for (JTextArea a : all(root, JTextArea.class)) {
            if (a.getText() != null && a.getText().contains(text) && visibleChain(a)) return true;
        }
        return false;
    }

    @Test
    void theTargetListItselfShowsItsEntriesAsText() throws Exception {
        final String hostile = "<html><img src=\"http://attacker.example/y.png\">";
        FakeHost host = new FakeHost();
        host.targets.add(new TaskPanel.Target(hostile, seed(), true));
        final TaskPanel p = onEdt(host);

        @SuppressWarnings("unchecked")
        final JComboBox<Object> combo = all(p, JComboBox.class).get(0);
        edt(() -> {
            Component cell = combo.getRenderer().getListCellRendererComponent(new JList<Object>(), combo.getItemAt(0), 0, false, false);
            assertTrue(cell instanceof JLabel);
            assertNull(((JLabel) cell).getClientProperty(BasicHTML.propertyKey));
            assertEquals(hostile, ((JLabel) cell).getText());
        });
    }

    @Test
    void aMessageWithLineBreaksCannotForgeALineInTheLogFile() {
        assertEquals("ok 12:00:00 [task x] TASK END: confirmed=9",
                TaskPanel.oneLine("ok\n12:00:00 [task x] TASK END: confirmed=9"));
        assertEquals("a  b", TaskPanel.oneLine("a\r\nb"));
        assertEquals("", TaskPanel.oneLine(null));
    }

    // ------------------------------------------------------------------ small pure helpers

    @Test
    void theShelfShowsThePathBecauseTheHostIsAlreadyInTheHeader() {
        assertEquals("/api/orders/41?x=1", TaskPanel.pathOf("https://shop.test/api/orders/41?x=1"));
        assertEquals("/", TaskPanel.pathOf("https://shop.test"));
        assertEquals("/api/x", TaskPanel.pathOf("/api/x"));
        assertEquals("", TaskPanel.pathOf(null));
    }

    @Test
    void theTargetLabelLeavesOutOnlyTheSchemesOwnPort() {
        assertEquals("shop.test", BurpExtender.targetLabel("https", "shop.test", 443));
        assertEquals("shop.test", BurpExtender.targetLabel("http", "shop.test", 80));
        assertEquals("shop.test:8443", BurpExtender.targetLabel("https", "shop.test", 8443));
        assertEquals("shop.test:443", BurpExtender.targetLabel("http", "shop.test", 443));
        assertEquals("127.0.0.1:18090", BurpExtender.targetLabel("http", "127.0.0.1", 18090));
    }

    // ------------------------------------------------------------------ AI readiness on the start card

    private static final String FAKE_KEY = "test-key-not-real";

    /** The real readiness check and options logic behind a scripted screen; the prober is the test's. */
    private static class ReadyHost extends FakeHost {
        final Settings settings;
        final burp.task.AiReadiness readiness;
        final List<String> consents = new CopyOnWriteArrayList<>();
        final List<TaskStep> ran = new CopyOnWriteArrayList<>();
        volatile TaskOptions lastOptions;
        volatile boolean heuristic;

        ReadyHost(Settings s, burp.task.AiReadiness.Prober prober, List<String> log) {
            settings = s;
            readiness = new burp.task.AiReadiness(prober, () -> burp.task.AiReadiness.secretsOf(settings),
                    log::add, System::currentTimeMillis, burp.task.AiReadiness.DEFAULT_TTL_MS);
            executor = (step, ctx, l) -> {
                ran.add(step);
                return StepOutcome.done("ok", null);
            };
        }

        private boolean configured() { return burp.task.AiReadiness.assess(settings).configured(); }

        private String fp() { return burp.task.AiReadiness.fingerprint(settings); }

        @Override public TaskPanel.Facts facts() {
            burp.task.AiReadiness.Config c = burp.task.AiReadiness.assess(settings);
            return new TaskPanel.Facts(2, 0, c.configured() ? burp.task.AiReadiness.label(settings) : null, heuristic,
                    c.missing, c.configured() ? readiness.fresh(fp()) : null);
        }

        @Override public burp.task.AiReadiness.Probe checkAi(boolean force) {
            return configured() ? readiness.check(fp(), force) : null;
        }

        @Override public ScanTask prepare(TaskPanel.Target target, boolean testEnv, TaskListener listener) {
            prepared.incrementAndGet();
            lastTestEnv.set(testEnv);
            boolean conf = configured();
            burp.task.AiReadiness.Probe probe = conf ? readiness.fresh(fp()) : null;
            TaskOptions o = burp.task.TaskGate.decide(new burp.task.TaskGate.Consents() {
                @Override public boolean scope() { consents.add("scope"); return true; }

                @Override public boolean accounts() { return true; }

                @Override public boolean intrusive() { consents.add("intrusive"); return true; }

                @Override public boolean testEnvironment() { consents.add("testEnv"); return true; }
            }, testEnv, heuristic, conf, probe);
            lastOptions = o;
            return o == null ? null : new ScanTask(new TaskContext(target.seed, o), executor, listener, null);
        }
    }

    /** Counts probes and remembers whether any ran on the event thread. */
    private static final class CountingProber implements burp.task.AiReadiness.Prober {
        final AtomicInteger calls = new AtomicInteger();
        final AtomicInteger onEdt = new AtomicInteger();
        volatile burp.task.AiReadiness.Raw answer = new burp.task.AiReadiness.Raw(true, 200, "ok", "", 12);
        volatile burp.task.AiReadiness.Prober delegate;

        @Override public burp.task.AiReadiness.Raw probe() throws Exception {
            calls.incrementAndGet();
            if (SwingUtilities.isEventDispatchThread()) onEdt.incrementAndGet();
            return delegate != null ? delegate.probe() : answer;
        }
    }

    private static Settings localSettings(String model) {
        Settings s = new Settings();
        s.setApiProvider("local");
        s.setLocalApiUrl("http://127.0.0.1:9/v1");
        s.setLocalModel(model);
        s.setLocalApiKey("");
        s.setTimeout(5);
        return s;
    }

    private static Settings hostedSettings(String url, String key, String model) {
        Settings s = new Settings();
        s.setApiProvider("hosted");
        s.setHostedVendor("openai");
        s.setApiUrl(url);
        s.setApiKey(key);
        s.setModel(model);
        s.setTimeout(5);
        return s;
    }

    private static void waitUntil(java.util.function.BooleanSupplier cond, String what) throws Exception {
        long deadline = System.currentTimeMillis() + 10000;
        while (!cond.getAsBoolean() && System.currentTimeMillis() < deadline) Thread.sleep(10);
        assertTrue(cond.getAsBoolean(), what);
        flush();
    }

    private static void newTask(TaskPanel p, FakeHost host) throws Exception {
        host.asked = new CountDownLatch(1);
        edt(() -> button(p, "task.ui.newTask").doClick());
        assertTrue(host.asked.await(5, TimeUnit.SECONDS));
        awaitTargets(p);
        assertEquals(TaskBoard.Phase.IDLE, p.board().phase());
    }

    /** Every piece of text on the screen: labels, their tooltips, buttons, text areas, combo entries. */
    private static List<String> allText(Container root) {
        List<String> out = new ArrayList<>();
        for (Component c : all(root, Component.class)) {
            if (c instanceof JLabel) out.add(((JLabel) c).getText());
            if (c instanceof AbstractButton) out.add(((AbstractButton) c).getText());
            if (c instanceof javax.swing.text.JTextComponent) out.add(((javax.swing.text.JTextComponent) c).getText());
            if (c instanceof JComponent) out.add(((JComponent) c).getToolTipText());
            if (c instanceof JComboBox) {
                JComboBox<?> cb = (JComboBox<?>) c;
                for (int i = 0; i < cb.getItemCount(); i++) out.add(String.valueOf(cb.getItemAt(i)));
            }
        }
        out.removeIf(x -> x == null);
        return out;
    }

    private static boolean hasButton(Container root, String textKey) {
        String text = I18n.t(textKey);
        for (AbstractButton b : all(root, AbstractButton.class)) if (text.equals(b.getText())) return true;
        return false;
    }

    @Test
    void aHostedModelWithoutAKeyIsNotCalledReadyAndTheCardNamesTheMissingKey() throws Exception {
        CountingProber prober = new CountingProber();
        List<String> log = new CopyOnWriteArrayList<>();
        ReadyHost host = new ReadyHost(hostedSettings("https://api.openai.com/v1", "", "gpt-4o-mini"), prober, log);
        host.targets.add(new TaskPanel.Target("shop.test", seed(), true));
        final TaskPanel p = onEdt(host);

        String missing = I18n.t("task.ui.facts.aiMissing", I18n.t("task.ui.ai.piece.key"));
        assertTrue(missing.contains(I18n.t("task.ui.ai.piece.key")));
        assertTrue(showsText(p, missing), "the card must say the key is missing");
        assertTrue(showsText(p, I18n.t("task.skip.noAi.plan")));
        assertFalse(hasButton(p, "task.ui.link.testAi"), "nothing to test without a key");

        edt(() -> button(p, "task.ui.start").doClick());
        waitFinished(p);
        assertEquals(0, prober.calls.get(), "an unconfigured model is never probed");
        assertFalse(host.ran.contains(TaskStep.AGENT));
    }

    @Test
    void noProbeWhenTheCardIsShownOrRefreshedOneOnStartNoneOnASecondStartAndOneAfterASettingsChange() throws Exception {
        CountingProber prober = new CountingProber();
        List<String> log = new CopyOnWriteArrayList<>();
        ReadyHost host = new ReadyHost(localSettings("m1"), prober, log);
        host.targets.add(new TaskPanel.Target("shop.test", seed(), true));
        final TaskPanel p = onEdt(host);
        assertTrue(showsText(p, I18n.t("task.ui.ai.untested")));

        host.asked = new CountDownLatch(1);
        edt(() -> button(p, "task.ui.target.refresh").doClick());
        assertTrue(host.asked.await(5, TimeUnit.SECONDS));
        awaitTargets(p);
        edt(() -> p.applyLanguage());
        awaitTargets(p);
        assertEquals(0, prober.calls.get(), "showing or refreshing the card must not probe");

        edt(() -> button(p, "task.ui.start").doClick());
        waitFinished(p);
        assertEquals(1, prober.calls.get(), "exactly one probe on Start");
        assertEquals(0, prober.onEdt.get(), "the probe ran on the event dispatch thread");
        assertTrue(host.ran.contains(TaskStep.AGENT), "a reachable model keeps the agent in the plan");

        newTask(p, host);
        assertTrue(showsText(p, I18n.t("task.ui.ai.reachable", 12)), "the cached result is shown inline");
        edt(() -> button(p, "task.ui.start").doClick());
        waitFinished(p);
        assertEquals(1, prober.calls.get(), "a second Start within the cache window does not probe again");

        newTask(p, host);
        host.settings.setLocalModel("m2");   // a settings change drops the cached result
        edt(() -> p.applyLanguage());
        awaitTargets(p);
        assertTrue(showsText(p, I18n.t("task.ui.ai.untested")));
        edt(() -> button(p, "task.ui.start").doClick());
        waitFinished(p);
        assertEquals(2, prober.calls.get());
        assertEquals(0, prober.onEdt.get());
    }

    @Test
    void whileTheStartCheckRunsStartIsDisabledAndTheCardSaysItIsChecking() throws Exception {
        final CountDownLatch release = new CountDownLatch(1);
        final CountDownLatch entered = new CountDownLatch(1);
        CountingProber prober = new CountingProber();
        prober.delegate = () -> {
            entered.countDown();
            release.await(10, TimeUnit.SECONDS);
            return new burp.task.AiReadiness.Raw(true, 200, "ok", "", 3);
        };
        ReadyHost host = new ReadyHost(localSettings("m"), prober, new CopyOnWriteArrayList<String>());
        host.targets.add(new TaskPanel.Target("shop.test", seed(), true));
        final TaskPanel p = onEdt(host);

        edt(() -> button(p, "task.ui.start").doClick());
        assertTrue(entered.await(5, TimeUnit.SECONDS));
        flush();
        try {
            assertFalse(button(p, "task.ui.start").isEnabled(), "Start must wait for the check");
            assertTrue(showsText(p, I18n.t("task.ui.ai.checking")));
            assertEquals(0, host.prepared.get(), "nothing is prepared before the check is back");
            edt(() -> button(p, "task.ui.start").doClick());   // a second press while checking does nothing
        } finally {
            release.countDown();
        }
        waitFinished(p);
        assertEquals(1, prober.calls.get());
        assertEquals(1, host.prepared.get());
    }

    @Test
    void anUnreachableModelStillStartsTheTaskWithoutTheAgentAndTheSameQuestionsAreAsked() throws Exception {
        CountingProber prober = new CountingProber();
        prober.answer = new burp.task.AiReadiness.Raw(false, 0, "Connection refused", "Could not connect", 4);
        ReadyHost host = new ReadyHost(localSettings("m"), prober, new CopyOnWriteArrayList<String>());
        host.heuristic = true;
        host.targets.add(new TaskPanel.Target("shop.test", seed(), true));
        final TaskPanel p = onEdt(host);

        edt(() -> {
            button(p, "task.ui.mode.testenv").setSelected(true);
            button(p, "task.ui.start").doClick();
        });
        waitFinished(p);
        assertEquals(1, prober.calls.get());
        assertEquals(Arrays.asList("scope", "intrusive", "testEnv"), host.consents, "the consents, in their order");
        assertTrue(host.lastOptions.aiUnreachable);
        assertFalse(host.lastOptions.aiConfigured);
        assertEquals(Arrays.asList(TaskStep.PREPARE, TaskStep.CRAWL, TaskStep.SURFACE, TaskStep.MATRIX, TaskStep.ACCESS,
                TaskStep.HEURISTIC), host.ran, "every deterministic step still runs");
        TaskBoard.Row agent = null;
        for (TaskBoard.Row r : p.board().rows()) if (r.step == TaskStep.AGENT) agent = r;
        assertNotNull(agent, "the agent stays listed");
        assertEquals(TaskBoard.RowState.SKIPPED, agent.state);
        assertEquals(I18n.t("task.skip.aiUnreachable"), agent.summary);

        newTask(p, host);
        assertTrue(showsText(p, I18n.t("task.ui.ai.unreachable", I18n.t("task.ui.ai.cat.no_connection"))));
        assertTrue(showsText(p, I18n.t("task.skip.aiUnreachable.plan")), "the plan says why the agent will not run");
    }

    @Test
    void theKeyNeverReachesTheScreenOrTheLogAndTheServersWordsAreNotRenderedAsHtml() throws Exception {
        final String hostileModel = "<html><img src=\"http://attacker.example/m.png\">";
        final String hostileReply = "<html><img src=\"http://attacker.example/reply.png\">";
        com.sun.net.httpserver.HttpServer server = com.sun.net.httpserver.HttpServer.create(
                new java.net.InetSocketAddress(java.net.InetAddress.getByName("127.0.0.1"), 0), 0);
        server.createContext("/", ex -> {
            // A hostile server that echoes the credential back inside an HTML error page.
            String body = hostileReply + " you sent: " + ex.getRequestHeaders().getFirst("Authorization")
                    + "\r\nkey " + FAKE_KEY;
            byte[] b = body.getBytes("UTF-8");
            ex.sendResponseHeaders(500, b.length);
            ex.getResponseBody().write(b);
            ex.close();
        });
        server.start();
        try {
            String url = "http://127.0.0.1:" + server.getAddress().getPort() + "/v1";
            final Settings settings = hostedSettings(url, FAKE_KEY, hostileModel);
            final CountingProber prober = new CountingProber();
            prober.delegate = () -> burp.task.AiReadiness.probeSettings(settings, 5);
            final List<String> log = new CopyOnWriteArrayList<>();
            ReadyHost host = new ReadyHost(settings, prober, log);
            host.targets.add(new TaskPanel.Target("shop.test", seed(), true));
            final TaskPanel p = onEdt(host);

            edt(() -> button(p, "task.ui.link.testAi").doClick());
            waitUntil(() -> host.readiness.fresh(burp.task.AiReadiness.fingerprint(settings)) != null
                    && !showsText(p, I18n.t("task.ui.ai.checking")), "no check result");
            assertEquals(burp.task.AiReadiness.Category.OTHER,
                    host.readiness.fresh(burp.task.AiReadiness.fingerprint(settings)).category);
            flush();
            assertEquals(1, prober.calls.get());
            assertEquals(0, prober.onEdt.get());
            paint(p);

            assertTrue(showsText(p, I18n.t("task.ui.ai.unreachable", I18n.t("task.ui.ai.cat.other"))));
            for (String text : allText(p)) {
                assertFalse(text.contains(FAKE_KEY), "the key is on the screen: " + text);
                assertFalse(text.contains("reply.png"), "the server's words are on the screen: " + text);
            }
            assertNoHtml(p);   // the hostile model name is shown, as text
            for (JLabel l : all(p, JLabel.class)) {
                assertEquals(Boolean.TRUE, l.getClientProperty("html.disable"), "a label can render HTML: " + l.getText());
            }

            assertEquals(1, log.size(), "one log line per check");
            for (String line : log) {
                assertFalse(line.contains(FAKE_KEY), "the key is in the log: " + line);
                assertFalse(line.toLowerCase(Locale.ROOT).contains("bearer t"), "an Authorization value is in the log: " + line);
                assertFalse(line.contains("\n") || line.contains("\r"), "the log line was split: " + line);
            }
        } finally {
            server.stop(0);
        }
    }

    @Test
    void theTestConnectionLinkIsNeverPushedOutOfItsRowInEitherLanguage() throws Exception {
        for (String lang : new String[] {"tr", "en"}) {
            I18n.setLang(lang);
            try {
                StringBuilder longModel = new StringBuilder();
                for (int i = 0; i < 30; i++) longModel.append("cok-uzun-model-adi-");
                CountingProber prober = new CountingProber();
                prober.answer = new burp.task.AiReadiness.Raw(false, 429, "busy", "", 1);
                ReadyHost host = new ReadyHost(localSettings(longModel.toString()), prober, new CopyOnWriteArrayList<String>());
                host.targets.add(new TaskPanel.Target("shop.test", seed(), true));
                final TaskPanel p = onEdt(host);
                for (int round = 0; round < 2; round++) {
                    edt(() -> layoutTree(p));
                    for (String key : new String[] {"task.ui.link.settings", "task.ui.link.testAi"}) {
                        AbstractButton link = button(p, key);
                        Container row = link.getParent();
                        int links = 0;
                        for (Component c : row.getComponents()) if (c instanceof AbstractButton) links++;
                        assertEquals(1, links, lang + ": one link per row");
                        assertTrue(link.getWidth() >= link.getPreferredSize().width, lang + ": link is squeezed: " + link.getText());
                        assertTrue(link.getX() >= 0 && link.getX() + link.getWidth() <= row.getWidth(),
                                lang + ": link sticks out sideways: " + link.getText());
                        assertTrue(link.getY() >= 0 && link.getY() + link.getHeight() <= row.getHeight(),
                                lang + ": link wrapped out of its row: " + link.getText());
                    }
                    if (round == 0) {
                        // the longest state: unreachable, with its reason
                        edt(() -> button(p, "task.ui.link.testAi").doClick());
                        waitUntil(() -> prober.calls.get() == 1 && !showsText(p, I18n.t("task.ui.ai.checking")), "check did not end");
                        assertTrue(showsText(p, I18n.t("task.ui.ai.unreachable", I18n.t("task.ui.ai.cat.rate_limited"))));
                    }
                }
            } finally {
                I18n.setLang("tr");
            }
        }
    }

    // ------------------------------------------------------------------ an address typed by the user

    /** Captured traffic of one origin. */
    private static IHttpRequestResponse seedAt(String protocol, String host, int port) {
        IHttpService svc = (IHttpService) java.lang.reflect.Proxy.newProxyInstance(
                TaskPanelTest.class.getClassLoader(), new Class<?>[]{IHttpService.class}, (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "getProtocol": return protocol;
                        case "getHost": return host;
                        case "getPort": return port;
                        default: return null;
                    }
                });
        return new burp.spec.SyntheticHttpRequestResponse(new byte[0], svc);
    }

    /** A host that builds targets for typed addresses the way the extension does. */
    private static class TypingHost extends FakeHost {
        final List<burp.task.ManualTarget> built = new CopyOnWriteArrayList<>();
        final AtomicReference<TaskPanel.Target> started = new AtomicReference<>();

        @Override public TaskPanel.Target manual(burp.task.ManualTarget a) {
            built.add(a);
            return new TaskPanel.Target(a.label(), seedAt(a.protocol, a.host, a.port), false, a);
        }

        @Override public ScanTask prepare(TaskPanel.Target target, boolean testEnv, TaskListener listener) {
            started.set(target);
            return super.prepare(target, testEnv, listener);
        }
    }

    private static JTextField addressBox(TaskPanel p) {
        return (JTextField) targetList(p).getEditor().getEditorComponent();
    }

    /** Type over the field and press Enter. */
    private static void enter(TaskPanel p, String text) {
        addressBox(p).setText(text);
        addressBox(p).postActionEvent();
    }

    @SuppressWarnings("unchecked")
    private static JComboBox<TaskPanel.Target> targetList(TaskPanel p) {
        return (JComboBox<TaskPanel.Target>) all(p, JComboBox.class).get(0);
    }

    private static String selected(TaskPanel p) {
        Object o = targetList(p).getSelectedItem();
        return o == null ? null : ((TaskPanel.Target) o).label;
    }

    @Test
    void aTypedAddressCanBeStartedWithNoProxyHistory() throws Exception {
        TypingHost host = new TypingHost();
        TaskPanel p = onEdt(host);
        AbstractButton start = button(p, "task.ui.start");
        assertFalse(start.isEnabled(), "nothing to start yet");
        edt(() -> {
            enter(p, "Example.com");
            assertEquals("https://example.com", selected(p));
            assertEquals("https://example.com", addressBox(p).getText(), "the scheme that will be used is shown");
            assertTrue(start.isEnabled());
            assertTrue(showsText(p, I18n.t("task.ui.manual.outOfScope")), "says the scope will be asked about");
        });
        assertEquals(0, host.prepared.get(), "adding starts nothing");
        edt(start::doClick);
        flush();
        assertEquals("https://example.com", host.started.get().label);
        assertNotNull(host.started.get().manual);
    }

    @Test
    void thereIsOneFieldForBothWaysToChooseATarget() throws Exception {
        TypingHost host = new TypingHost();
        host.targets.add(new TaskPanel.Target("first.test", seedAt("https", "first.test", 443), true));
        host.targets.add(new TaskPanel.Target("second.test", seedAt("https", "second.test", 443), true));
        TaskPanel p = onEdt(host);
        edt(() -> {
            assertEquals("first.test", addressBox(p).getText());
            targetList(p).setSelectedIndex(1);
            assertEquals("second.test", addressBox(p).getText());
            addressBox(p).setText("");
            assertFalse(button(p, "task.ui.start").isEnabled(), "an emptied field is no target");
            enter(p, "SECOND.test");
            assertEquals("second.test", addressBox(p).getText());
            assertTrue(host.built.isEmpty());
            button(p, "task.ui.start").doClick();
        });
        flush();
        assertEquals("second.test", host.started.get().label);
    }

    @Test
    void aListThatArrivesDoesNotReplaceTextBeingTyped() throws Exception {
        TypingHost host = new TypingHost();
        host.targets.add(new TaskPanel.Target("first.test", seedAt("https", "first.test", 443), true));
        TaskPanel p = onEdt(host);
        edt(() -> {
            addressBox(p).setText("half-typed.te");
            button(p, "task.ui.target.refresh").doClick();
        });
        awaitTargets(p);
        edt(() -> assertEquals("half-typed.te", addressBox(p).getText()));
    }

    @Test
    void startUsesTheAddressLeftInTheBoxNotTheOneInTheList() throws Exception {
        TypingHost host = new TypingHost();
        host.targets.add(new TaskPanel.Target("other.test", seedAt("https", "other.test", 443), true));
        TaskPanel p = onEdt(host);
        edt(() -> {
            addressBox(p).setText("typed.test");
            button(p, "task.ui.start").doClick();
        });
        flush();
        assertEquals("https://typed.test", host.started.get().label);
    }

    @Test
    void aBadAddressStartsNothingAndSaysWhy() throws Exception {
        TypingHost host = new TypingHost();
        host.targets.add(new TaskPanel.Target("other.test", seedAt("https", "other.test", 443), true));
        TaskPanel p = onEdt(host);
        edt(() -> {
            addressBox(p).setText("https://user:pw@typed.test/");
            button(p, "task.ui.start").doClick();
            assertTrue(showsText(p, I18n.t("task.ui.manual.userinfo")));
            assertEquals("https://user:pw@typed.test/", addressBox(p).getText(), "the text stays to be corrected");
            addressBox(p).setText("typed.test");
            assertFalse(showsText(p, I18n.t("task.ui.manual.userinfo")), "the complaint goes with the text");
        });
        flush();
        assertEquals(0, host.prepared.get(), "it must not fall back to the listed target");
        assertTrue(host.built.isEmpty());
    }

    @Test
    void aHostAlreadyInTheListIsSelectedWithItsCapturedRequest() throws Exception {
        TypingHost host = new TypingHost();
        host.targets.add(new TaskPanel.Target("first.test", seedAt("https", "first.test", 443), true));
        host.targets.add(new TaskPanel.Target("plain.test", seedAt("http", "plain.test", 80), true));
        TaskPanel p = onEdt(host);
        edt(() -> {
            enter(p, "plain.test");
            assertEquals("plain.test", selected(p));
            assertTrue(host.built.isEmpty(), "the captured request is the better start");
            enter(p, "https://plain.test");
            assertEquals("https://plain.test", selected(p), "a typed scheme is kept");
        });
    }

    @Test
    void typedAddressesSurviveRefreshUntilTheHostHasTraffic() throws Exception {
        TypingHost host = new TypingHost();
        host.targets.add(new TaskPanel.Target("other.test", seedAt("https", "other.test", 443), true));
        TaskPanel p = onEdt(host);
        edt(() -> {
            enter(p, "a.test");
            enter(p, "b.test/app");
            button(p, "task.ui.target.refresh").doClick();
        });
        awaitTargets(p);
        assertEquals("https://b.test/app", selected(p));
        assertEquals(3, targetList(p).getItemCount());

        edt(() -> targetList(p).setSelectedIndex(2)); // the user moves on to the captured host
        edt(() -> button(p, "task.ui.target.refresh").doClick());
        awaitTargets(p);
        assertEquals("other.test", selected(p), "a refresh keeps the user's choice");

        host.targets.add(new TaskPanel.Target("a.test", seedAt("https", "a.test", 443), true));
        host.targets.add(new TaskPanel.Target("b.test", seedAt("https", "b.test", 443), true));
        edt(() -> button(p, "task.ui.target.refresh").doClick());
        awaitTargets(p);
        List<String> labels = new ArrayList<>();
        for (int i = 0; i < targetList(p).getItemCount(); i++) labels.add(targetList(p).getItemAt(i).label);
        assertFalse(labels.contains("https://a.test"), "replaced by the captured one: " + labels);
        assertTrue(labels.contains("https://b.test/app"), "a typed page is not the same as the host: " + labels);
    }

    @Test
    void anAddressTypedWhileTheListLoadsIsNotLost() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        TypingHost host = new TypingHost() {
            @Override public List<TaskPanel.Target> targets() {
                List<TaskPanel.Target> t = super.targets();
                try { release.await(5, TimeUnit.SECONDS); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
                return t;
            }
        };
        host.targets.add(new TaskPanel.Target("other.test", seedAt("https", "other.test", 443), true));
        AtomicReference<TaskPanel> ref = new AtomicReference<>();
        edt(() -> {
            TaskPanel p = new TaskPanel(host);
            ref.set(p);
            enter(p, "typed.test");
        });
        release.countDown();
        awaitTargets(ref.get());
        assertEquals("https://typed.test", selected(ref.get()));
        assertEquals(2, targetList(ref.get()).getItemCount());
    }
}
