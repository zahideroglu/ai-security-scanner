package burp;

import burp.TaskPanel.PlainLabel;
import burp.chat.ChatTool;
import burp.chat.Conversation;
import burp.chat.Entry;
import burp.engine.AgentControl;
import burp.i18n.Glyphs;
import burp.i18n.I18n;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.event.PopupMenuEvent;
import javax.swing.event.PopupMenuListener;
import javax.swing.text.DefaultCaret;
import javax.swing.text.DefaultEditorKit;
import java.awt.*;
import java.awt.event.ActionEvent;
import java.awt.event.HierarchyEvent;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * The task screen as a conversation: the tasks on the left, what was said and done in the middle, the message
 * box at the bottom.
 *
 * <p>Everything it knows comes from {@link Conversation}; this class draws it and passes on what the user does.
 * What must survive a redraw (open details, a half-typed instruction, a draft message) is kept per task in
 * {@link Page}, not in the components.
 *
 * <p>Any text here can come from the target or from the model. It is shown literally: in text areas, or in
 * {@link PlainLabel}s, never where Swing would read it as HTML.
 */
public class ChatPanel extends JPanel {

    /** What the screen needs from the extension. */
    public interface Host {
        /** A new, empty task. */
        Conversation create();
        /** Hosts the user can pick, best choice first. Called off the EDT. */
        List<TaskPanel.Target> targets();
        /** Null when a model is configured, else one line why not. EDT, quick. */
        String aiProblem();
        /** Skill ids for the "/" menu. Called off the EDT. */
        List<String> skills();
        /** Ask the user to confirm that the target is a test environment. EDT. */
        boolean confirmTestEnvironment();
        void sendToRepeater(String target, byte[] request, String name);
        void openFindings();
        void openSettings();
        void openFullScan();
        /** Something in this task changed. Any thread, often. */
        default void changed(Conversation c) { }
        /** The user deleted this task for good. EDT. */
        default void deleted(Conversation c) { }
    }

    private static final int SIDEBAR_WIDTH = 232;
    /** The conversation column is never wider than this, however wide the window. */
    private static final int COLUMN = 880;
    /** The strip left of every entry that holds its mark. */
    private static final int GUTTER = 28;
    /** Text shown per area; the rest is announced, not drawn. */
    static final int MAX_CHARS = 64 * 1024;
    private static final int MAX_LINE_CHARS = 400;

    private final Host host;
    private final List<Page> pages = new ArrayList<>();         // EDT only
    private Page current;                                       // EDT only
    private final AtomicBoolean renderQueued = new AtomicBoolean();
    private volatile boolean disposed;
    private int loading;                                        // EDT only
    private List<String> targets = Collections.emptyList();
    private List<String> skills = Collections.emptyList();
    private String aiProblem;
    private final Timer clock;

    private String keepText = "";
    private boolean keepWarn;
    private WrapArea keepNote;

    private DefaultListModel<Page> listModel;
    private JList<Page> list;
    private JPanel centre;
    private Row goalBar;
    private PlainLabel goalText;
    private JButton jumpBtn;
    private Stack composer;
    private Stack queueBox;
    private String drawnQueue = "";
    private Row problemRow;
    private PlainLabel problemText;
    private DefaultListModel<String> slashModel;
    private JList<String> slashList;
    private JComponent slashBox;
    private boolean slashDismissed;
    private JTextArea input;
    private JButton sendBtn;
    private JButton stopBtn;
    private JComboBox<String> targetCombo;
    private JComboBox<AgentControl.Mode> modeCombo;
    private JCheckBox testEnvBox;
    private PlainLabel hint;
    private String hintOnce;
    private EmptyView emptyView;
    /** Above the message box, so that it is in sight wherever the conversation is scrolled to. */
    private Row statusRow;
    private JLabel statusMark;
    private PlainLabel statusText;
    private AbstractButton goOnBtn;
    /** True while the screen sets its own controls: their events are not the user's. */
    private boolean syncing;
    /** The message being written while there is no task yet. */
    private String looseDraft = "";

    /** One task with what the screen remembers about it. EDT only, except {@link #sentTo}. */
    private static final class Page {
        final Conversation c;
        String draft = "";
        final Set<Long> open = new HashSet<>();
        final Map<Long, Boolean> groups = new HashMap<>();
        final Map<Long, String> redirects = new HashMap<>();
        /** The target selected when a tool call appeared, for "Send to Repeater" after the target was changed. */
        final Map<Long, String> sentTo = new ConcurrentHashMap<>();
        Feed feed;
        JScrollPane scroll;
        boolean stick = true;
        /** Something was added while the user was reading further up. */
        boolean missed;
        int entriesSeen;
        long drawn = -1;
        /** The user message whose turn was stopped; -1 when no stop is under way. */
        long stopping = -1;

        Page(Conversation c) { this.c = c; }
    }

    public ChatPanel(Host host) {
        if (host == null) throw new IllegalArgumentException("host is required");
        this.host = host;
        setLayout(new BorderLayout());
        clock = new Timer(1000, e -> {
            renderStatus();
        });
        buildUi();
        refreshChoices();
        addHierarchyListener(e -> {
            if ((e.getChangeFlags() & HierarchyEvent.SHOWING_CHANGED) == 0 || !isShowing() || disposed) return;
            refreshChoices();
            for (Page p : pages) p.drawn = -1; // a finding may have been marked elsewhere meanwhile
            queueRender();
        });
    }

    // ================================================================== public API

    /** Put {@code displayText} into the message box of the current task (a new one when there is none). */
    public void attach(String displayText) {
        if (displayText == null || displayText.isEmpty()) return;
        if (ensureCurrent() == null) return;
        String have = input.getText();
        setInput(have.isEmpty() || Character.isWhitespace(have.charAt(have.length() - 1))
                ? have + displayText : have + " " + displayText);
        input.requestFocusInWindow();
    }

    /** Send {@code text} as the first message of a new task. Without a model it waits in the message box. */
    public void ask(String text) {
        String t = text == null ? "" : text.trim();
        if (t.isEmpty()) return;
        Page p = newPage();
        if (p == null) return;
        select(p);
        aiProblem = host.aiProblem();
        if (aiProblem == null) p.c.submit(t);
        else setInput(t);
        render();
    }

    public List<Conversation> conversations() {
        List<Conversation> out = new ArrayList<>();
        for (Page p : pages) out.add(p.c);
        return out;
    }

    /** Re-read the texts after a language switch; running tasks keep running. */
    public void applyLanguage() {
        buildUi();
    }

    /** Stop the timers and end every conversation (extension unload). */
    public void dispose() {
        disposed = true;
        clock.stop();
        for (Page p : pages) {
            p.c.setOnChange(null);
            p.c.close();
        }
    }

    // ================================================================== tasks

    private Page newPage() {
        Conversation c = host.create();
        if (c == null) return null;
        Page p = new Page(c);
        if (!targets.isEmpty()) c.suggestTarget(targets.get(0));
        add(p);
        return p;
    }

    private void add(final Page p) {
        p.c.setOnChange(() -> {
            noteTargets(p);
            host.changed(p.c);
            queueRender();
        });
        pages.add(p);
    }

    /** Tasks from an earlier session join the list. The newest is shown unless the user has already begun something. EDT. */
    public void restore(List<Conversation> earlier) {
        if (disposed || earlier.isEmpty()) return;
        Page newest = null;
        for (Conversation c : earlier) {
            Page p = new Page(c);
            p.entriesSeen = c.entries().size(); // where those calls went is in their requests
            add(p);
            if (newest == null || c.updatedAt() >= newest.c.updatedAt()) newest = p;
        }
        if (current == null ? looseDraft.trim().isEmpty() : isBlank(current)) select(newest);
        else render();
    }

    /** One line under the task list on how the tasks are kept; {@code warn} when they are not. EDT. */
    public void setKeepNote(String text, boolean warn) {
        keepText = text;
        keepWarn = warn;
        renderKeepNote();
    }

    private void renderKeepNote() {
        keepNote.set(keepText);
        keepNote.setForeground(keepWarn ? warnInk() : ColorScheme.TEXT_SECONDARY);
        keepNote.setVisible(!keepText.isEmpty());
        revalidate();
    }

    /** Worker threads: remember where each new call went, as an entry does not carry its target. */
    private static void noteTargets(Page p) {
        List<Entry> es = p.c.entries();
        synchronized (p.sentTo) {
            for (int i = p.entriesSeen; i < es.size(); i++) {
                if (es.get(i).kind == Entry.Kind.TOOL) p.sentTo.put(es.get(i).id, p.c.target());
            }
            p.entriesSeen = Math.max(p.entriesSeen, es.size());
        }
    }

    private Page ensureCurrent() {
        if (current != null) return current;
        String draft = looseDraft;
        Page p = newPage();
        if (p == null) return null;
        p.draft = draft;
        looseDraft = "";
        select(p);
        return p;
    }

    private void newTaskClicked() {
        Page blank = null;
        for (Page p : pages) if (isBlank(p)) blank = p;
        if (blank == null) blank = newPage();
        if (blank == null) return;
        select(blank);
        input.requestFocusInWindow();
    }

    private static boolean isBlank(Page p) {
        return p.c.title().isEmpty() && p.c.entries().isEmpty() && p.draft.trim().isEmpty();
    }

    private void select(Page p) {
        current = p;
        hintOnce = null;
        slashDismissed = false;
        setInput(p == null ? looseDraft : p.draft);
        render();
    }

    private void rename(Page p) {
        String name = askName(titleOf(p));
        if (name != null && !name.trim().isEmpty()) p.c.rename(oneLine(name));
    }

    private void delete(Page p) {
        if (!isBlank(p) && !confirmDelete(titleOf(p), p.c.state() != Conversation.State.IDLE)) return;
        p.c.setOnChange(null);
        host.deleted(p.c);
        p.c.close();
        pages.remove(p);
        if (current == p) {
            List<Page> left = ordered();
            select(left.isEmpty() ? null : left.get(0));
        } else {
            render();
        }
    }

    /** The new name, or null when the user cancelled. */
    String askName(String now) {
        JTextField f = new JTextField(now, 30);
        JPanel box = new JPanel(new BorderLayout(0, 6));
        box.add(new PlainLabel(I18n.t("chat.ui.rename.label")), BorderLayout.NORTH);
        box.add(f, BorderLayout.CENTER);
        int r = JOptionPane.showConfirmDialog(this, box, I18n.t("chat.ui.menu.rename"),
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        return r == JOptionPane.OK_OPTION ? f.getText() : null;
    }

    /** Deleting is final: the saved copy goes too. */
    boolean confirmDelete(String title, boolean running) {
        WrapArea text = new WrapArea(I18n.t(running ? "chat.ui.delete.running" : "chat.ui.delete.idle", title));
        text.setSize(380, 10); // so that it knows its height
        return JOptionPane.showConfirmDialog(this, text, I18n.t("chat.ui.delete.title"),
                JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE) == JOptionPane.YES_OPTION;
    }

    private static String titleOf(Page p) {
        String t = oneLine(p.c.title());
        if (t.startsWith("/goal ")) t = t.substring(6); // the goal itself names the task better
        return t.isEmpty() ? I18n.t("chat.ui.new") : t;
    }

    private List<Page> ordered() {
        final Map<Page, Long> at = new HashMap<>(); // read once: it moves while we sort
        for (Page p : pages) at.put(p, p.c.updatedAt());
        List<Page> out = new ArrayList<>(pages);
        out.sort((a, b) -> Long.compare(at.get(b), at.get(a)));
        return out;
    }

    // ================================================================== what the user does

    private void send() {
        String text = input.getText();
        if (text.trim().isEmpty() || aiProblem != null) return;
        Page p = ensureCurrent();
        if (p == null) return;
        p.stick = true;
        setInput("");
        p.c.submit(text);
        render();
    }

    private void stop() {
        if (current == null) return;
        current.stopping = lastUser(current.c.entries());
        current.c.stop();
        render();
    }

    /**
     * Remove the goal. While the agent works on it the command would only wait in the queue, behind the very
     * loop it is meant to end, so it is taken next.
     */
    private void clearGoal() {
        if (current == null) return;
        Conversation c = current.c;
        c.submit("/goal clear");
        List<Conversation.Queued> q = c.queued();
        for (int i = q.size() - 1; i >= 0; i--) {
            if (q.get(i).text.equals("/goal clear")) {
                c.runNow(q.get(i).id);
                break;
            }
        }
        render();
    }

    private void targetPicked() {
        if (syncing) return;
        Object t = targetCombo.getSelectedItem();
        Page p = ensureCurrent();
        if (t == null || p == null || t.equals(p.c.target())) return;
        // "This is a test environment" was said about the other host.
        boolean reset = p.c.isTestEnv();
        if (reset) p.c.setTestEnv(false);
        p.c.setTarget((String) t);
        hintOnce = reset ? I18n.t("chat.ui.testenv.reset") : null;
        render();
    }

    private void modePicked() {
        if (syncing) return;
        Object m = modeCombo.getSelectedItem();
        Page p = ensureCurrent();
        if (m == null || p == null) return;
        p.c.setMode((AgentControl.Mode) m);
        hintOnce = null;
        render();
    }

    private void testEnvClicked() {
        if (syncing) return;
        boolean on = testEnvBox.isSelected();
        Page p = ensureCurrent();
        if (p != null) {
            String asked = p.c.target();
            // The dialog lets other events through: the answer counts only for the target it was about.
            boolean yes = on && host.confirmTestEnvironment() && asked.equals(p.c.target());
            p.c.setTestEnv(yes);
        }
        hintOnce = null;
        render();
    }

    private void starterPicked(String message) {
        // An attached request stays in front of the suggestion.
        String have = input.getText().trim();
        setInput(have.startsWith("@") && !have.contains(message) ? have + " " + message : message);
        input.requestFocusInWindow();
    }

    /** Replace the message box's text. */
    private void setInput(String text) {
        input.setText(text);
        input.setCaretPosition(input.getDocument().getLength());
    }

    private void inputChanged() {
        if (current != null) current.draft = input.getText();
        else looseDraft = input.getText();
        renderSlash();
        renderSendState();
        composer.revalidate();
        revalidate();
    }

    // ================================================================== hosts and skills

    /** Fetch the hosts and skills in the background. */
    private void refreshChoices() {
        if (disposed || loading > 0) return;
        loading++;
        Thread t = new Thread(() -> {
            final List<String> hosts = new ArrayList<>();
            List<String> ids = Collections.emptyList();
            try {
                Set<String> seen = new LinkedHashSet<>();
                List<TaskPanel.Target> got = host.targets();
                if (got != null) for (TaskPanel.Target x : got) if (x != null && !x.label.isEmpty()) seen.add(x.label);
                hosts.addAll(seen);
                List<String> s = host.skills();
                if (s != null) ids = new ArrayList<>(s);
            } catch (RuntimeException e) {
                ScanLogger.get().log("chat", "targets or skills could not be read: " + oneLine(String.valueOf(e)));
            }
            final List<String> found = ids;
            SwingUtilities.invokeLater(() -> {
                loading--;
                if (disposed) return;
                targets = hosts;
                skills = found;
                if (!targets.isEmpty()) {
                    for (Page p : pages) p.c.suggestTarget(targets.get(0));
                }
                renderSlash();
                render();
            });
        }, "chat-choices");
        t.setDaemon(true);
        t.start();
    }

    /** The host list is still being fetched. EDT only. */
    boolean loadingChoices() { return loading > 0; }

    // ================================================================== building

    private void buildUi() {
        String text = input == null ? "" : input.getText();
        removeAll();
        for (Page p : pages) { p.feed = null; p.scroll = null; p.drawn = -1; }
        drawnQueue = "";
        add(buildSidebar(), BorderLayout.WEST);

        goalText = new PlainLabel(" ");
        PlainLabel goalName = new PlainLabel(I18n.t("chat.ui.goal"));
        goalName.setFont(sized(0f, Font.BOLD));
        goalBar = new Row(8, goalName, goalText, link("chat.ui.goal.remove", this::clearGoal));
        goalBar.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 1, 0, ColorScheme.BORDER_LIGHT), new EmptyBorder(7, 16, 7, 16)));

        centre = new JPanel(new BorderLayout());
        centre.add(goalBar, BorderLayout.NORTH);
        centre.add(buildComposer(), BorderLayout.SOUTH);
        add(centre, BorderLayout.CENTER);
        emptyView = new EmptyView();
        setInput(text);
        render();
        revalidate();
        repaint();
    }

    private JComponent buildSidebar() {
        PlainLabel head = new PlainLabel(I18n.t("chat.ui.tasks"));
        head.setFont(sized(2f, Font.BOLD));
        JPanel top = new JPanel(new BorderLayout(8, 0));
        top.setBorder(new EmptyBorder(12, 14, 10, 10));
        top.add(head, BorderLayout.CENTER);
        top.add(button("chat.ui.new", this::newTaskClicked), BorderLayout.EAST);

        listModel = new DefaultListModel<>();
        list = new JList<Page>(listModel) {
            @Override public JToolTip createToolTip() {
                JToolTip tip = super.createToolTip();
                tip.putClientProperty("html.disable", Boolean.TRUE);
                return tip;
            }
            @Override public String getToolTipText(MouseEvent e) {
                Page p = pageAt(e.getPoint());
                return p == null ? null : titleOf(p);
            }
            /** Long names are cut with "…" instead of running out of the column. */
            @Override public boolean getScrollableTracksViewportWidth() { return true; }
        };
        ToolTipManager.sharedInstance().registerComponent(list);
        list.setCellRenderer(new TaskRenderer());
        list.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        list.setFixedCellHeight(2 * list.getFontMetrics(sized(0f, Font.PLAIN)).getHeight() + 14);
        list.setOpaque(false);
        list.getAccessibleContext().setAccessibleName(I18n.t("chat.ui.tasks"));
        list.addListSelectionListener(e -> {
            Page p = list.getSelectedValue();
            if (!e.getValueIsAdjusting() && !syncing && p != null && p != current) select(p);
        });
        list.addMouseListener(new MouseAdapter() {
            @Override public void mousePressed(MouseEvent e) { menu(e); }
            @Override public void mouseReleased(MouseEvent e) { menu(e); }
            private void menu(MouseEvent e) {
                Page p = e.isPopupTrigger() ? pageAt(e.getPoint()) : null;
                if (p != null) taskMenu(p).show(list, e.getX(), e.getY());
            }
        });
        bind(list, KeyStroke.getKeyStroke(KeyEvent.VK_F2, 0), "chat.rename", () -> {
            if (current != null) rename(current);
        });
        bind(list, KeyStroke.getKeyStroke(KeyEvent.VK_DELETE, 0), "chat.delete", () -> {
            if (current != null) delete(current);
        });

        JScrollPane scroll = new JScrollPane(list, ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED,
                ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        scroll.setBorder(null);
        scroll.setOpaque(false);
        scroll.getViewport().setOpaque(false);
        JPanel side = new JPanel(new BorderLayout());
        side.setPreferredSize(new Dimension(SIDEBAR_WIDTH, 100));
        side.setBorder(BorderFactory.createMatteBorder(0, 0, 0, 1, ColorScheme.BORDER_LIGHT));
        side.add(top, BorderLayout.NORTH);
        side.add(scroll, BorderLayout.CENTER);
        keepNote = new WrapArea("");
        keepNote.setFont(sized(-1f, Font.PLAIN));
        keepNote.setBorder(new EmptyBorder(8, 14, 10, 12));
        renderKeepNote();
        side.add(keepNote, BorderLayout.SOUTH);
        return side;
    }

    private Page pageAt(Point at) {
        int i = list.locationToIndex(at);
        return i >= 0 && list.getCellBounds(i, i).contains(at) ? listModel.get(i) : null;
    }

    JPopupMenu taskMenu(final Page p) {
        JPopupMenu m = new JPopupMenu();
        JMenuItem r = new JMenuItem(I18n.t("chat.ui.menu.rename"));
        r.addActionListener(e -> rename(p));
        JMenuItem d = new JMenuItem(I18n.t("chat.ui.menu.delete"));
        d.addActionListener(e -> delete(p));
        m.add(r);
        m.add(d);
        return m;
    }

    private JComponent buildComposer() {
        jumpBtn = link("chat.ui.jump", () -> {
            if (current == null || current.scroll == null) return;
            current.stick = true;
            JScrollBar b = current.scroll.getVerticalScrollBar();
            b.setValue(b.getMaximum());
            render();
        });
        jumpBtn.setVisible(false);

        statusMark = new JLabel(new Mark(Mark.Kind.RUNNING));
        statusText = new PlainLabel(" ");
        goOnBtn = link("chat.ui.goon", () -> {
            if (current == null || aiProblem != null) return;
            current.stick = true;
            current.c.submit(I18n.t("chat.ui.goon.msg"));
            render();
        });
        statusRow = new Row(8, statusMark, statusText, goOnBtn);
        statusRow.setBorder(new EmptyBorder(4, 2, 8, 0));
        statusRow.setVisible(false);

        problemText = new PlainLabel(" ");
        problemText.setForeground(warnInk());
        problemRow = new Row(10, new JLabel(new Mark(Mark.Kind.WAITING)), problemText,
                link("chat.ui.settings", host::openSettings));

        queueBox = new Stack(0, 0);

        slashModel = new DefaultListModel<>();
        slashList = new JList<>(slashModel);
        slashList.setCellRenderer(new SlashRenderer());
        slashList.setFocusable(false); // the keys stay in the message box
        slashList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        slashList.addMouseListener(new MouseAdapter() {
            @Override public void mouseClicked(MouseEvent e) { pickSlash(); }
        });
        JScrollPane slashScroll = new JScrollPane(slashList, ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED,
                ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        slashScroll.setBorder(BorderFactory.createLineBorder(ColorScheme.BORDER_DARK));
        slashBox = slashScroll;
        slashBox.setVisible(false);

        input = new HintArea(I18n.t("chat.ui.input"));
        input.setLineWrap(true);
        input.setWrapStyleWord(true);
        input.setFont(sized(1f, Font.PLAIN));
        input.setBorder(new EmptyBorder(8, 10, 8, 10));
        input.getAccessibleContext().setAccessibleName(I18n.t("chat.ui.input.name"));
        input.setFocusTraversalKeysEnabled(false); // Tab picks a command, otherwise it moves on (see below)
        bind(input, KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, 0), "chat.enter", () -> {
            if (slashBox.isVisible()) pickSlash();
            else send();
        });
        input.getInputMap().put(KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, KeyEvent.SHIFT_DOWN_MASK),
                DefaultEditorKit.insertBreakAction);
        bind(input, KeyStroke.getKeyStroke(KeyEvent.VK_TAB, 0), "chat.tab", () -> {
            if (slashBox.isVisible()) pickSlash();
            else input.transferFocus();
        });
        bind(input, KeyStroke.getKeyStroke(KeyEvent.VK_TAB, KeyEvent.SHIFT_DOWN_MASK), "chat.backtab",
                () -> input.transferFocusBackward());
        bind(input, KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0), "chat.escape", () -> {
            slashDismissed = true;
            renderSlash();
        });
        bindArrow(KeyEvent.VK_UP, "chat.up", -1, DefaultEditorKit.upAction);
        bindArrow(KeyEvent.VK_DOWN, "chat.down", 1, DefaultEditorKit.downAction);
        input.getDocument().addDocumentListener(new Typed(this::inputChanged));
        GrowingScroll box = new GrowingScroll(input);

        targetCombo = new JComboBox<>();
        targetCombo.setRenderer(new PlainRenderer() {
            @Override String text(Object v) { return v == null ? I18n.t("chat.ui.target.none") : oneLine((String) v); }
        });
        targetCombo.getAccessibleContext().setAccessibleName(I18n.t("chat.ui.target"));
        targetCombo.addActionListener(e -> targetPicked());
        targetCombo.addPopupMenuListener(new PopupMenuListener() {
            @Override public void popupMenuWillBecomeVisible(PopupMenuEvent e) { refreshChoices(); }
            @Override public void popupMenuWillBecomeInvisible(PopupMenuEvent e) { }
            @Override public void popupMenuCanceled(PopupMenuEvent e) { }
        });
        targetCombo.setPreferredSize(new Dimension(220, targetCombo.getPreferredSize().height));
        modeCombo = new JComboBox<>(AgentControl.Mode.values());
        modeCombo.setRenderer(new PlainRenderer() {
            @Override String text(Object v) {
                return v == null ? "" : I18n.t("chat.ui.mode." + v.toString().toLowerCase(Locale.ROOT));
            }
        });
        modeCombo.getAccessibleContext().setAccessibleName(I18n.t("chat.ui.mode"));
        modeCombo.addActionListener(e -> modePicked());
        testEnvBox = new JCheckBox(I18n.t("chat.ui.testenv"));
        testEnvBox.setOpaque(false);
        testEnvBox.setToolTipText(I18n.t("chat.ui.testenv.tip"));
        testEnvBox.addActionListener(e -> testEnvClicked());
        stopBtn = button("chat.ui.stop", this::stop);
        sendBtn = primary("chat.ui.send", this::send);

        JPanel controls = new JPanel();
        controls.setLayout(new BoxLayout(controls, BoxLayout.X_AXIS));
        controls.setOpaque(false);
        controls.setBorder(new EmptyBorder(8, 0, 0, 0));
        controls.add(targetCombo);
        controls.add(Box.createHorizontalStrut(8));
        controls.add(modeCombo);
        controls.add(Box.createHorizontalStrut(12));
        controls.add(testEnvBox);
        controls.add(Box.createHorizontalGlue());
        controls.add(Box.createHorizontalStrut(12));
        controls.add(stopBtn);
        controls.add(Box.createHorizontalStrut(8));
        controls.add(sendBtn);
        targetCombo.setMinimumSize(new Dimension(90, targetCombo.getPreferredSize().height));
        targetCombo.setMaximumSize(new Dimension(280, targetCombo.getPreferredSize().height));
        modeCombo.setMaximumSize(modeCombo.getPreferredSize());

        hint = new PlainLabel(" ");
        hint.setFont(sized(-1f, Font.PLAIN));
        hint.setForeground(ColorScheme.TEXT_SECONDARY);
        hint.setBorder(new EmptyBorder(6, 2, 0, 0));

        composer = new Stack(0, COLUMN);
        // The feed gives up a scroll bar's width on the right; the same here keeps both columns in line.
        composer.setBorder(new EmptyBorder(6, 20, 12, 20 + new JScrollBar().getPreferredSize().width));
        composer.add(jumpBtn);
        composer.add(statusRow);
        composer.add(problemRow);
        composer.add(queueBox);
        composer.add(slashBox);
        composer.add(box);
        composer.add(controls);
        composer.add(hint);
        return composer;
    }

    private void bindArrow(int key, String name, int step, String otherwise) {
        final Action normal = input.getActionMap().get(otherwise);
        input.getInputMap().put(KeyStroke.getKeyStroke(key, 0), name);
        input.getActionMap().put(name, new AbstractAction() {
            @Override public void actionPerformed(ActionEvent e) {
                if (!slashBox.isVisible()) {
                    if (normal != null) normal.actionPerformed(e);
                    return;
                }
                int n = slashModel.getSize();
                int i = (slashList.getSelectedIndex() + step + n) % n;
                slashList.setSelectedIndex(i);
                slashList.ensureIndexIsVisible(i);
            }
        });
    }

    private static void bind(JComponent c, KeyStroke key, String name, final Runnable action) {
        c.getInputMap().put(key, name);
        c.getActionMap().put(name, new AbstractAction() {
            @Override public void actionPerformed(ActionEvent e) { action.run(); }
        });
    }

    // ================================================================== rendering

    private void queueRender() {
        if (renderQueued.compareAndSet(false, true)) {
            SwingUtilities.invokeLater(() -> {
                renderQueued.set(false);
                render();
            });
        }
    }

    /** Draw everything that changed. EDT only. */
    private void render() {
        if (disposed) return;
        aiProblem = host.aiProblem();
        if (current != null && isShowing()) current.c.markRead();
        renderList();
        renderFeed();
        renderQueue();
        renderControls();
        renderSendState();
        renderStatus();
        composer.revalidate();
        composer.repaint();
    }

    private void renderList() {
        List<Page> want = ordered();
        boolean same = listModel.getSize() == want.size();
        for (int i = 0; same && i < want.size(); i++) same = listModel.get(i) == want.get(i);
        syncing = true;
        try {
            if (!same) {
                listModel.clear();
                for (Page p : want) listModel.addElement(p);
            }
            if (current == null) list.clearSelection();
            else if (list.getSelectedValue() != current) list.setSelectedValue(current, true);
        } finally {
            syncing = false;
        }
        list.repaint();
    }

    private void renderFeed() {
        Page p = current;
        // The version first: a change between the two reads is then drawn next time instead of being missed.
        long v = p == null ? 0 : p.c.version();
        List<Entry> entries = p == null ? Collections.<Entry>emptyList() : p.c.entries();
        Component want;
        if (entries.isEmpty()) {
            want = emptyView;
        } else {
            if (p.feed == null) buildFeed(p);
            want = p.scroll;
            if (v != p.drawn) {
                if (p.drawn >= 0 && !p.stick) p.missed = true;
                p.drawn = v;
                p.feed.show(entries);
            }
            if (p.stopping >= 0 && (p.c.state() == Conversation.State.IDLE || lastUser(entries) != p.stopping)) {
                p.stopping = -1;
            }
        }
        if (want.getParent() != centre) {
            Component old = ((BorderLayout) centre.getLayout()).getLayoutComponent(BorderLayout.CENTER);
            if (old != null) centre.remove(old);
            centre.add(want, BorderLayout.CENTER);
            centre.revalidate();
            centre.repaint();
        }
        boolean live = p != null && p.c.state() != Conversation.State.IDLE;
        if (live && !clock.isRunning()) clock.start();
        if (!live) clock.stop();
        if (p != null && p.stick) p.missed = false;
        jumpBtn.setVisible(p != null && p.missed);

        String goal = p == null ? "" : p.c.goal();
        goalBar.setVisible(!goal.isEmpty());
        goalText.setText(oneLine(goal));
        goalText.setToolTipText(goal.isEmpty() ? null : tip(goal));
    }

    private static long lastUser(List<Entry> entries) {
        for (int i = entries.size() - 1; i >= 0; i--) if (entries.get(i).kind == Entry.Kind.USER) return entries.get(i).id;
        return 0;
    }

    private void buildFeed(final Page p) {
        p.feed = new Feed(p);
        p.scroll = new JScrollPane(p.feed, ScrollPaneConstants.VERTICAL_SCROLLBAR_ALWAYS,
                ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        p.scroll.setBorder(null);
        p.scroll.getVerticalScrollBar().setUnitIncrement(18);
        p.drawn = -1;
        final BoundedRangeModel m = p.scroll.getVerticalScrollBar().getModel();
        final int[] was = {m.getMaximum(), m.getExtent()};
        // Follow the end while the user is there. When the content or the window changed size that is our move;
        // any other change is the user scrolling, and decides whether we keep following.
        m.addChangeListener(e -> {
            boolean end = m.getValue() + m.getExtent() >= m.getMaximum() - 24;
            if (m.getMaximum() != was[0] || m.getExtent() != was[1]) {
                was[0] = m.getMaximum();
                was[1] = m.getExtent();
                if (p.stick) m.setValue(m.getMaximum() - m.getExtent());
                else if (end) p.stick = true;
            } else {
                p.stick = end;
            }
            if (p.stick && p.missed) {
                p.missed = false;
                queueRender();
            }
        });
    }

    private void renderQueue() {
        final Page p = current;
        List<Conversation.Queued> q = p == null ? Collections.<Conversation.Queued>emptyList() : p.c.queued();
        boolean held = p != null && p.c.isQueueHeld();
        StringBuilder key = new StringBuilder(held ? "h" : "");
        for (Conversation.Queued x : q) key.append(System.identityHashCode(x)).append(',');
        queueBox.setVisible(!q.isEmpty());
        if (key.toString().equals(drawnQueue)) return;
        drawnQueue = key.toString();
        queueBox.removeAll();
        if (q.isEmpty()) return;
        WrapArea note = new WrapArea(I18n.t(held ? "chat.ui.queue.held" : "chat.ui.queue", q.size()));
        note.setFont(sized(-1f, held ? Font.BOLD : Font.PLAIN));
        note.setForeground(held ? warnInk() : ColorScheme.TEXT_SECONDARY);
        note.setBorder(new EmptyBorder(2, 2, 4, 0));
        queueBox.add(note);
        Stack rows = new Stack(4, 0);
        for (final Conversation.Queued x : q) {
            PlainLabel text = new PlainLabel(oneLine(x.text));
            text.setToolTipText(tip(x.text));
            JPanel acts = new JPanel(new FlowLayout(FlowLayout.RIGHT, 12, 0));
            acts.setOpaque(false);
            acts.add(link("chat.ui.queue.now", () -> { p.c.runNow(x.id); render(); }));
            acts.add(link("chat.ui.queue.remove", () -> { p.c.removeQueued(x.id); render(); }));
            Band row = new Band(ColorScheme.CHAT_SYSTEM_BG, null, null);
            row.setBorder(new EmptyBorder(5, 10, 5, 0));
            row.add(new Row(8, null, text, acts));
            rows.add(row);
        }
        rows.setBorder(new EmptyBorder(0, 0, 8, 0));
        // Four rows, then it scrolls: the conversation keeps its room.
        JScrollPane s = new CappedScroll(rows, rows.getComponent(0).getPreferredSize().height * 4 + 20);
        queueBox.add(s);
    }

    private void renderControls() {
        Page p = current;
        String target = p == null ? "" : p.c.target();
        AgentControl.Mode mode = p == null ? AgentControl.Mode.SMART : p.c.mode();
        boolean test = p != null && p.c.isTestEnv();
        syncing = true;
        try {
            List<String> want = new ArrayList<>(targets);
            if (!target.isEmpty() && !want.contains(target)) want.add(0, target);
            boolean same = targetCombo.getItemCount() == want.size();
            for (int i = 0; same && i < want.size(); i++) same = want.get(i).equals(targetCombo.getItemAt(i));
            if (!same) {
                targetCombo.removeAllItems();
                for (String t : want) targetCombo.addItem(t);
            }
            Object sel = !target.isEmpty() ? target : p == null && !want.isEmpty() ? want.get(0) : null;
            if (targetCombo.getSelectedItem() != sel) targetCombo.setSelectedItem(sel);
            targetCombo.setEnabled(!want.isEmpty() || loading > 0);
            targetCombo.setToolTipText(null);
            modeCombo.setSelectedItem(mode);
            testEnvBox.setSelected(test);
        } finally {
            syncing = false;
        }
        String line = hintOnce;
        if (line == null) {
            line = I18n.t("chat.ui.mode." + mode.name().toLowerCase(Locale.ROOT)
                    + (mode == AgentControl.Mode.AUTONOMOUS && test ? ".test" : "") + ".desc");
        }
        hint.setText(line);
        hint.setToolTipText(line);
        problemRow.setVisible(aiProblem != null);
        problemText.setText(oneLine(aiProblem));
        problemText.setToolTipText(tip(aiProblem));
        problemRow.setBorder(new EmptyBorder(2, 0, 8, 0));
    }

    /** Is it working, waiting for the user, or done? And how long did it take. Also called every second. */
    private void renderStatus() {
        Page p = current;
        Conversation.Run r = p == null ? null : p.c.run();
        Conversation.State state = p == null ? Conversation.State.IDLE : p.c.state();
        Mark.Kind mark;
        String text;
        Color ink = ColorScheme.TEXT_SECONDARY;
        boolean goOn = false;
        if (r == null || (state == Conversation.State.IDLE && (r.end == null || r.steps == 0 && r.end == Conversation.End.DONE))) {
            statusRow.setVisible(false);
            return;
        }
        if (state == Conversation.State.WAITING) {
            mark = Mark.Kind.WAITING;
            text = I18n.t("chat.ui.status.waiting");
            ink = warnInk();
        } else if (state == Conversation.State.RUNNING) {
            mark = Mark.Kind.RUNNING;
            ink = ColorScheme.TEXT_PRIMARY;
            String now = I18n.t("chat.ui.status.tool");
            if (p.stopping >= 0) now = I18n.t("chat.ui.stopping");
            else if (r.thinkingMs >= 0) now = I18n.t("chat.ui.status.model", r.thinkingMs / 1000);
            text = I18n.t("chat.ui.status.running", r.steps + 1, time(r.elapsedMs), now);
        } else {
            mark = r.end == Conversation.End.DONE ? Mark.Kind.OK : r.end == Conversation.End.FAILED ? Mark.Kind.FAILED : Mark.Kind.CANCELLED;
            goOn = r.end == Conversation.End.LIMIT || r.end == Conversation.End.STUCK;
            text = I18n.t("chat.ui.status." + r.end.name().toLowerCase(Locale.ROOT)) + " · "
                    + I18n.t("chat.ui.status.took", r.steps, time(r.elapsedMs), time(r.modelMs));
        }
        statusMark.setIcon(new Mark(mark));
        statusText.setText(text);
        statusText.setToolTipText(text);
        statusText.setForeground(ink);
        goOnBtn.setVisible(goOn);
        statusRow.setVisible(true);
        composer.revalidate();
    }

    private static String time(long ms) {
        long s = Math.max(0, ms) / 1000;
        return s < 60 ? I18n.t("chat.ui.time.s", s) : I18n.t("chat.ui.time.m", s / 60, s % 60);
    }

    private void renderSendState() {
        boolean busy = current != null && current.c.state() != Conversation.State.IDLE;
        sendBtn.setText(I18n.t(busy ? "chat.ui.enqueue" : "chat.ui.send"));
        sendBtn.setEnabled(aiProblem == null && !input.getText().trim().isEmpty());
        stopBtn.setVisible(busy);
        boolean stopping = current != null && current.stopping >= 0;
        stopBtn.setEnabled(!stopping);
        stopBtn.setText(I18n.t(stopping ? "chat.ui.stopping" : "chat.ui.stop"));
    }

    // ------------------------------------------------------------------ the "/" menu

    private void renderSlash() {
        String text = input.getText();
        boolean command = text.startsWith("/") && text.indexOf(' ') < 0 && text.indexOf('\n') < 0;
        if (!text.startsWith("/")) slashDismissed = false;
        List<String> want = new ArrayList<>();
        if (command && !slashDismissed) {
            String typed = text.substring(1).toLowerCase(Locale.ROOT);
            if ("goal".startsWith(typed)) want.add("goal");
            for (String s : skills) if (s.toLowerCase(Locale.ROOT).startsWith(typed) && !s.equals("goal")) want.add(s);
        }
        boolean same = want.size() == slashModel.getSize();
        for (int i = 0; same && i < want.size(); i++) same = want.get(i).equals(slashModel.get(i));
        if (!same) {
            String keep = slashList.getSelectedValue();
            slashModel.clear();
            for (String s : want) slashModel.addElement(s);
            slashList.setVisibleRowCount(Math.min(7, Math.max(1, want.size())));
            slashList.setSelectedIndex(want.isEmpty() ? -1 : Math.max(0, want.indexOf(keep)));
        }
        slashBox.setVisible(!want.isEmpty());
        composer.revalidate();
    }

    private void pickSlash() {
        String s = slashList.getSelectedValue();
        if (s != null) setInput("/" + s + " ");
    }

    // ================================================================== the feed

    /** The entries of one task, top to bottom. Views are kept by entry id and updated in place. */
    private final class Feed extends Stack implements Scrollable {
        private final Page page;
        private final Map<Long, View> views = new HashMap<>();
        private final Map<Long, GroupView> groups = new HashMap<>();

        Feed(Page page) {
            super(0, COLUMN);
            this.page = page;
            setOpaque(false);
            setBorder(new EmptyBorder(10, 20, 14, 20));
        }

        void show(List<Entry> entries) {
            List<Component> want = new ArrayList<>();
            for (int i = 0; i < entries.size(); ) {
                int end = i;
                while (end < entries.size() && finishedTool(entries.get(end))) end++;
                if (end - i < 2) {
                    want.add(viewOf(entries.get(i), false));
                    i++;
                    continue;
                }
                long id = entries.get(i).id;
                int failed = 0;
                boolean anyOpen = false;
                for (Entry e : entries.subList(i, end)) {
                    if (e.state != Entry.State.OK) failed++;
                    anyOpen |= page.open.contains(e.id);
                }
                // Rows the user is reading must not fold away under them.
                if (anyOpen && !page.groups.containsKey(id)) page.groups.put(id, true);
                boolean open = Boolean.TRUE.equals(page.groups.get(id));
                GroupView g = groups.get(id);
                if (g == null) groups.put(id, g = new GroupView(page, id));
                g.update(end - i, failed, open);
                want.add(g);
                for (Entry e : entries.subList(i, end)) {
                    View v = viewOf(e, true);
                    if (open) want.add(v);
                }
                i = end;
            }

            // Remove, then insert: a component that stays is never taken out, so it keeps focus and caret.
            Set<Component> keep = new HashSet<>(want);
            for (Component c : getComponents()) if (!keep.contains(c)) remove(c);
            for (int i = 0; i < want.size(); i++) {
                if (i >= getComponentCount() || getComponent(i) != want.get(i)) add(want.get(i), i);
            }
            revalidate();
            repaint();
        }

        private boolean finishedTool(Entry e) {
            return e.kind == Entry.Kind.TOOL && e.state != Entry.State.RUNNING;
        }

        private View viewOf(Entry e, boolean inGroup) {
            View v = views.get(e.id);
            if (v == null) {
                switch (e.kind) {
                    case USER:     v = new UserView(); break;
                    case AGENT:    v = new AgentView(); break;
                    case TOOL:     v = new ToolView(page); break;
                    case APPROVAL: v = new ApprovalView(page); break;
                    case FINDING:  v = new FindingView(); break;
                    default:       v = new NoticeView(); break;
                }
                views.put(e.id, v);
            }
            // An entry never changes, it is replaced. Only a finding can be marked elsewhere behind our back.
            if (v.drawn != e || v.grouped != inGroup || e.kind == Entry.Kind.FINDING) v.update(e, inGroup);
            v.drawn = e;
            v.grouped = inGroup;
            return v;
        }

        /** Asked by the viewport before it has given us its width, so take the width from there. */
        @Override public Dimension getPreferredSize() {
            int w = getParent() instanceof JViewport ? getParent().getWidth() : getWidth();
            return new Dimension(w, heightFor(w));
        }

        @Override public Dimension getPreferredScrollableViewportSize() { return new Dimension(600, 400); }
        @Override public int getScrollableUnitIncrement(Rectangle r, int o, int d) { return 18; }
        @Override public int getScrollableBlockIncrement(Rectangle r, int o, int d) { return Math.max(18, r.height - 40); }
        @Override public boolean getScrollableTracksViewportWidth() { return true; }
        @Override public boolean getScrollableTracksViewportHeight() { return false; }
    }

    /** Redraw after the user opened or closed something: the row they clicked stays where it is. */
    private void toggled(Page p) {
        p.stick = false;
        p.feed.show(p.c.entries());
    }

    /** One entry of the feed. */
    private abstract static class View extends Stack {
        Entry drawn;
        boolean grouped;

        View() { super(0, 0); }
        abstract void update(Entry e, boolean inGroup);
    }

    private final class UserView extends View {
        private final WrapArea text = new WrapArea("");

        UserView() {
            text.setFont(sized(1f, Font.PLAIN));
            text.setForeground(ColorScheme.TEXT_PRIMARY);
            Band band = new Band(ColorScheme.CHAT_USER_BG, ColorScheme.PRIMARY_BLUE, null);
            band.setBorder(new EmptyBorder(9, GUTTER, 9, 14));
            band.add(text);
            setBorder(new EmptyBorder(14, 0, 8, 0));
            add(band);
        }

        @Override void update(Entry e, boolean inGroup) { text.set(shown(e.text, false)); }
    }

    private final class AgentView extends View {
        private final WrapArea text = new WrapArea("");

        AgentView() {
            text.setFont(sized(1f, Font.PLAIN));
            text.setForeground(ColorScheme.TEXT_PRIMARY);
            setBorder(new EmptyBorder(8, GUTTER, 8, 14));
            add(text);
        }

        @Override void update(Entry e, boolean inGroup) { text.set(shown(e.text, false)); }
    }

    private final class NoticeView extends View {
        private final JLabel mark = markLabel();
        private final WrapArea text = new WrapArea("");

        NoticeView() {
            text.setFont(sized(0f, Font.PLAIN));
            Row row = new Row(0, mark, text, null);
            row.top = true;
            setBorder(new EmptyBorder(6, 0, 6, 14));
            add(row);
        }

        @Override void update(Entry e, boolean inGroup) {
            boolean failed = e.state == Entry.State.FAILED;
            mark.setIcon(new Mark(Mark.of(e.state)));
            text.setForeground(failed ? errorInk() : ColorScheme.TEXT_SECONDARY);
            text.set(shown(e.text, false));
        }
    }

    /** One tool call on one line; its exchange opens below it. */
    private final class ToolView extends View {
        private final Page page;
        private final JLabel mark = markLabel();
        private final HeadLine line = new HeadLine();
        private final JButton toggle;
        private JComponent details;
        private Entry entry;

        ToolView(Page page) {
            this.page = page;
            toggle = link("chat.ui.details", this::toggle);
            add(new Row(0, mark, line, toggle));
        }

        private void toggle() {
            if (!page.open.remove(entry.id)) page.open.add(entry.id);
            render(true);
            toggled(page);
        }

        @Override void update(Entry e, boolean inGroup) {
            setBorder(new EmptyBorder(3, inGroup ? GUTTER : 0, 3, 0));
            if (e == entry) return;
            boolean exchange = entry == null || e.request != entry.request || e.response != entry.response
                    || !e.text.equals(entry.text);
            entry = e;
            render(exchange);
        }

        private void render(boolean rebuild) {
            Entry e = entry;
            boolean failed = e.state == Entry.State.FAILED;
            mark.setIcon(new Mark(Mark.of(e.state)));
            line.set(oneLine(e.title), oneLine(e.text), failed ? errorInk() : ColorScheme.TEXT_SECONDARY);
            boolean longText = e.text.length() > 90 || e.text.indexOf('\n') >= 0;
            boolean has = e.request != null || e.response != null || longText;
            boolean open = has && page.open.contains(e.id);
            toggle.setVisible(has);
            toggle.setText(I18n.t(open ? "chat.ui.details.hide" : "chat.ui.details"));
            if (rebuild || !open) {
                if (details != null) remove(details);
                details = null;
            }
            if (open && details == null) add(details = build(e, longText));
        }

        private JComponent build(final Entry e, boolean longText) {
            Stack s = new Stack(8, 0);
            s.setBorder(new EmptyBorder(4, GUTTER, 8, 0));
            if (longText) {
                WrapArea t = new WrapArea(shown(e.text, false));
                t.setForeground(ColorScheme.TEXT_SECONDARY);
                s.add(t);
            }
            if (e.request != null || e.response != null) {
                s.add(new Columns(side("chat.ui.details.request", e.request), side("chat.ui.details.response", e.response)));
            }
            if (e.request != null && e.request.length > 0) {
                JButton b = button("chat.ui.details.repeater", () -> {
                    String t = page.sentTo.get(e.id);
                    String name = oneLine(e.title);
                    host.sendToRepeater(t == null ? page.c.target() : t, e.request.clone(),
                            name.length() > 40 ? name.substring(0, 40) : name);
                });
                JPanel acts = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
                acts.setOpaque(false);
                acts.add(b);
                s.add(acts);
            }
            return s;
        }

        private JComponent side(String key, byte[] data) {
            PlainLabel l = new PlainLabel(I18n.t(key));
            l.setFont(sized(-1f, Font.BOLD));
            l.setForeground(ColorScheme.TEXT_SECONDARY);
            Stack s = new Stack(4, 0);
            s.add(l);
            s.add(new MonoBox(data == null || data.length == 0 ? I18n.t("chat.ui.details.empty") : shown(data), 240));
            return s;
        }
    }

    /** Several finished calls in a row, folded into one line. */
    private final class GroupView extends Stack {
        private final HeadLine line = new HeadLine();
        private final JLabel mark = markLabel();
        private final JButton toggle;

        GroupView(final Page page, final long id) {
            super(0, 0);
            toggle = link("chat.ui.group.show", () -> {
                page.groups.put(id, !Boolean.TRUE.equals(page.groups.get(id)));
                toggled(page);
            });
            setBorder(new EmptyBorder(3, 0, 3, 0));
            add(new Row(0, mark, line, toggle));
        }

        void update(int count, int failed, boolean open) {
            mark.setIcon(new Mark(Mark.Kind.GROUP));
            line.set(I18n.t("chat.ui.group", count), failed == 0 ? "" : I18n.t("chat.ui.group.failed", failed),
                    warnInk());
            toggle.setText(I18n.t(open ? "chat.ui.details.hide" : "chat.ui.group.show"));
        }
    }

    /** A call the user has to decide on; one line once it is decided. */
    private final class ApprovalView extends View {
        private final Page page;
        private Entry entry;

        ApprovalView(Page page) { this.page = page; }

        @Override void update(Entry e, boolean inGroup) {
            if (e == entry) return;
            entry = e;
            removeAll();
            if (e.state == Entry.State.WAITING) {
                setBorder(new EmptyBorder(10, 0, 10, 0));
                add(card(e));
            } else {
                page.redirects.remove(e.id);
                setBorder(new EmptyBorder(3, 0, 3, 0));
                String key = e.state == Entry.State.APPROVED ? "chat.ui.approval.approved"
                        : e.state == Entry.State.REJECTED ? "chat.ui.approval.rejected" : "chat.ui.approval.cancelled";
                HeadLine line = new HeadLine();
                line.set(I18n.t(key) + ": " + oneLine(e.title), oneLine(e.text), ColorScheme.TEXT_PRIMARY);
                JLabel mark = markLabel();
                mark.setIcon(new Mark(Mark.of(e.state)));
                add(new Row(0, mark, line, null));
            }
        }

        private JComponent card(final Entry e) {
            Band card = new Band(ColorScheme.BG_CARD, ColorScheme.WARNING_ORANGE, ColorScheme.BORDER_LIGHT);
            card.setBorder(new EmptyBorder(12, GUTTER, 14, 16));

            PlainLabel head = new PlainLabel(I18n.t("chat.ui.approval"));
            head.setFont(sized(-1f, Font.BOLD));
            head.setForeground(warnInk());
            card.add(head);
            WrapArea title = new WrapArea(oneLine(e.title));
            title.setFont(sized(2f, Font.BOLD));
            title.setForeground(ColorScheme.TEXT_PRIMARY);
            title.setBorder(new EmptyBorder(3, 0, 0, 0));
            card.add(title);
            if (e.risk == ChatTool.Risk.WRITE || e.risk == ChatTool.Risk.SCAN) {
                boolean write = e.risk == ChatTool.Risk.WRITE;
                WrapArea risk = new WrapArea(I18n.t(write ? "chat.ui.approval.write" : "chat.ui.approval.scan"));
                risk.setForeground(write ? errorInk() : ColorScheme.TEXT_SECONDARY);
                risk.setBorder(new EmptyBorder(4, 0, 0, 0));
                card.add(risk);
            }
            if (!e.detail.isEmpty()) {
                Stack d = new Stack(0, 0);
                d.setBorder(new EmptyBorder(9, 0, 0, 0));
                d.add(new MonoBox(shown(e.detail, true), 220));
                card.add(d);
            }

            final List<JComponent> controls = new ArrayList<>();
            final Hinted field = new Hinted(I18n.t("chat.ui.approval.redirect"));
            JButton yes = primary("chat.ui.approval.yes", () -> decide(e, Conversation.Choice.APPROVE, "", controls));
            JButton task = button("chat.ui.approval.task", () -> decide(e, Conversation.Choice.APPROVE_TASK, "", controls));
            task.setToolTipText(I18n.t("chat.ui.approval.task.tip"));
            JButton no = button("chat.ui.approval.no", () -> decide(e, Conversation.Choice.REJECT, "", controls));
            final JButton redirect = button("chat.ui.approval.redirect.send", () -> {
                String say = field.getText().trim();
                if (!say.isEmpty()) decide(e, Conversation.Choice.REDIRECT, say, controls);
            });

            String half = page.redirects.get(e.id);
            field.setText(half == null ? "" : half);
            redirect.setEnabled(!field.getText().trim().isEmpty());
            field.getAccessibleContext().setAccessibleName(I18n.t("chat.ui.approval.redirect"));
            field.getDocument().addDocumentListener(new Typed(() -> {
                page.redirects.put(e.id, field.getText());
                redirect.setEnabled(!field.getText().trim().isEmpty());
            }));
            field.addActionListener(x -> redirect.doClick());

            JPanel acts = new JPanel();
            acts.setLayout(new BoxLayout(acts, BoxLayout.X_AXIS));
            acts.setOpaque(false);
            acts.setBorder(new EmptyBorder(12, 0, 10, 0));
            acts.add(yes);
            acts.add(Box.createHorizontalStrut(8));
            if (e.rememberable) {
                acts.add(task);
                acts.add(Box.createHorizontalStrut(8));
            }
            acts.add(no);
            acts.add(Box.createHorizontalGlue());
            card.add(acts);
            card.add(new Row(8, null, field, redirect));
            Collections.addAll(controls, yes, task, no, redirect, field);
            return card;
        }

        /** The answer reaches the entry through the worker; until then a second click must not count. */
        private void decide(Entry e, Conversation.Choice c, String say, List<JComponent> controls) {
            for (JComponent x : controls) x.setEnabled(false);
            page.c.answer(e.id, c, say);
        }
    }

    private final class FindingView extends View {
        private final Band band = new Band(ColorScheme.BG_CARD, ColorScheme.SEVERITY_INFO, ColorScheme.BORDER_LIGHT);
        private final PlainLabel severity = new PlainLabel();
        private final PlainLabel title = new PlainLabel();
        private final PlainLabel tag = new PlainLabel();
        private final PlainLabel where = new PlainLabel();
        private final WrapArea text = new WrapArea("");

        FindingView() {
            severity.setFont(sized(-1f, Font.BOLD));
            title.setFont(sized(1f, Font.BOLD));
            title.setForeground(ColorScheme.TEXT_PRIMARY);
            tag.setFont(sized(-1f, Font.BOLD));
            tag.setBorder(new EmptyBorder(0, 0, 0, 4)); // in line with the link below it
            where.setForeground(ColorScheme.TEXT_SECONDARY);
            text.setForeground(ColorScheme.TEXT_SECONDARY);
            text.setBorder(new EmptyBorder(6, 0, 0, 0));
            band.setBorder(new EmptyBorder(10, GUTTER, 11, 14));
            band.add(new Row(12, severity, title, tag));
            Row second = new Row(12, null, where, link("chat.ui.finding.open", host::openFindings));
            second.setBorder(new EmptyBorder(4, 0, 0, 0));
            band.add(second);
            band.add(text);
            setBorder(new EmptyBorder(8, 0, 8, 0));
            add(band);
        }

        @Override void update(Entry e, boolean inGroup) {
            Finding f = e.finding;
            String sev = f == null ? "" : f.getEffectiveSeverity();
            band.bar = ColorScheme.getSeverityColor(sev);
            severity.setText(severityText(sev));
            severity.setForeground(severityInk(sev));
            title.setText(oneLine(e.title));
            title.setToolTipText(tip(e.title));
            boolean fp = f != null && f.isFalsePositive();
            boolean review = f == null || f.isForReview();
            tag.setText(I18n.t(fp ? "chat.ui.finding.fp" : review ? "chat.ui.finding.review" : "chat.ui.finding.verified"));
            tag.setForeground(fp ? ColorScheme.TEXT_SECONDARY : review ? warnInk() : okInk());
            where.setText(f == null ? " " : oneLine(TaskPanel.pathOf(f.getAffectedUrl())));
            String d = shown(e.text, false);
            text.set(d.length() > 500 ? d.substring(0, 500) + "…" : d); // all of it is in Findings
        }
    }

    /** What a task shows before its first message. */
    private final class EmptyView extends JPanel {
        private final Stack body = new Stack(0, COLUMN);

        EmptyView() {
            setLayout(new BorderLayout());
            PlainLabel title = new PlainLabel(I18n.t("chat.ui.empty.title"));
            title.setFont(sized(7f, Font.BOLD));
            title.setBorder(new EmptyBorder(0, 8, 0, 0));
            body.add(title);
            WrapArea sub = new WrapArea(I18n.t("chat.ui.empty.sub"));
            sub.setForeground(ColorScheme.TEXT_SECONDARY);
            sub.setBorder(new EmptyBorder(6, 8, 18, 0));
            body.add(sub);
            for (String id : new String[]{"map", "access", "js", "review"}) body.add(new Starter("chat.ui.start." + id));
            JPanel full = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
            full.setOpaque(false);
            full.setBorder(new EmptyBorder(16, 4, 0, 0));
            full.add(link("chat.ui.fullscan", host::openFullScan));
            body.add(full);
            body.setBorder(new EmptyBorder(48, 20, 20, 20 + new JScrollBar().getPreferredSize().width));
            JScrollPane s = new CappedScroll(body, Integer.MAX_VALUE);
            add(s, BorderLayout.CENTER);
        }
    }

    /** One suggestion: what it is for, and the message it puts into the message box. */
    private final class Starter extends JButton implements Flow {
        private final Stack text = new Stack(3, 0);

        Starter(String key) {
            final String message = I18n.t(key + ".msg");
            getAccessibleContext().setAccessibleName(I18n.t(key));
            PlainLabel name = new PlainLabel(I18n.t(key));
            name.setFont(sized(1f, Font.BOLD));
            name.setForeground(ColorScheme.TEXT_PRIMARY);
            PlainLabel sub = new PlainLabel(message);
            sub.setFont(sized(-1f, Font.PLAIN));
            sub.setForeground(ColorScheme.TEXT_SECONDARY);
            text.add(name);
            text.add(sub);
            setLayout(new BorderLayout());
            add(text, BorderLayout.CENTER);
            setToolTipText(message);
            setContentAreaFilled(false);
            setRolloverEnabled(true);
            setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createMatteBorder(1, 0, 0, 0, ColorScheme.BORDER_LIGHT), new EmptyBorder(11, 8, 11, 8)));
            setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            addActionListener(e -> starterPicked(message));
        }

        @Override public int heightFor(int w) {
            Insets in = getInsets();
            return text.heightFor(w - in.left - in.right) + in.top + in.bottom;
        }

        @Override protected void paintComponent(Graphics g) {
            if (getModel().isRollover() || isFocusOwner()) {
                g.setColor(ColorScheme.CHAT_SYSTEM_BG);
                g.fillRect(0, 1, getWidth(), getHeight() - 1);
            }
            super.paintComponent(g);
        }
    }

    // ================================================================== list renderers

    private final class TaskRenderer extends JPanel implements ListCellRenderer<Page> {
        private final JLabel mark = new JLabel();
        private final PlainLabel title = new PlainLabel();
        private final PlainLabel sub = new PlainLabel();
        private final JPanel text = new JPanel(new GridLayout(2, 1));

        TaskRenderer() {
            setLayout(new BorderLayout(10, 0));
            setBorder(new EmptyBorder(5, 14, 5, 10));
            mark.setPreferredSize(new Dimension(Mark.S, Mark.S));
            sub.setFont(sized(-1f, Font.PLAIN));
            text.setOpaque(false);
            text.add(title);
            text.add(sub);
            add(mark, BorderLayout.WEST);
            add(text, BorderLayout.CENTER);
        }

        /** A cell renderer has no peer, so it lays itself out the moment it is sized. */
        @Override public void setBounds(int x, int y, int w, int h) {
            super.setBounds(x, y, w, h);
            doLayout();
            text.doLayout();
        }

        @Override public Component getListCellRendererComponent(JList<? extends Page> l, Page p, int index,
                                                                boolean selected, boolean focus) {
            Conversation.State s = p.c.state();
            boolean failed = p.c.isLastTurnFailed();
            boolean unread = p.c.isUnread() && p != current;
            Mark.Kind kind;
            String word;
            if (s == Conversation.State.WAITING) { kind = Mark.Kind.WAITING; word = "waiting"; }
            else if (s == Conversation.State.RUNNING) { kind = Mark.Kind.RUNNING; word = "running"; }
            else if (failed) { kind = Mark.Kind.FAILED; word = "failed"; }
            else if (unread) { kind = Mark.Kind.UNREAD; word = "unread"; }
            else { kind = Mark.Kind.NONE; word = "idle"; }
            mark.setIcon(new Mark(kind));
            title.setText(titleOf(p));
            title.setFont(sized(0f, unread || s == Conversation.State.WAITING ? Font.BOLD : Font.PLAIN));
            String host = oneLine(p.c.target());
            sub.setText(I18n.t("chat.ui.row." + word) + (host.isEmpty() ? "" : " · " + host));
            setOpaque(selected);
            setBackground(ColorScheme.TABLE_SELECTION_BG);
            title.setForeground(selected ? ColorScheme.TABLE_SELECTION_FG : ColorScheme.TEXT_PRIMARY);
            sub.setForeground(selected ? ColorScheme.TABLE_SELECTION_FG : ColorScheme.TEXT_SECONDARY);
            getAccessibleContext().setAccessibleName(title.getText() + ", " + sub.getText());
            return this;
        }
    }

    private final class SlashRenderer extends JPanel implements ListCellRenderer<String> {
        private final PlainLabel name = new PlainLabel();
        private final PlainLabel sub = new PlainLabel();

        SlashRenderer() {
            setLayout(new BorderLayout(14, 0));
            setBorder(new EmptyBorder(5, 10, 5, 10));
            name.setFont(sized(0f, Font.BOLD));
            add(name, BorderLayout.WEST);
            add(sub, BorderLayout.CENTER);
        }

        @Override public void setBounds(int x, int y, int w, int h) {
            super.setBounds(x, y, w, h);
            doLayout();
        }

        @Override public Component getListCellRendererComponent(JList<? extends String> l, String s, int index,
                                                                boolean selected, boolean focus) {
            name.setText("/" + oneLine(s));
            sub.setText(I18n.t(s.equals("goal") ? "chat.ui.slash.goal" : "chat.ui.slash.skill"));
            setBackground(selected ? ColorScheme.TABLE_SELECTION_BG : l.getBackground());
            name.setForeground(selected ? ColorScheme.TABLE_SELECTION_FG : ColorScheme.TEXT_PRIMARY);
            sub.setForeground(selected ? ColorScheme.TABLE_SELECTION_FG : ColorScheme.TEXT_SECONDARY);
            return this;
        }
    }

    private abstract static class PlainRenderer extends DefaultListCellRenderer {
        abstract String text(Object value);

        @Override public Component getListCellRendererComponent(JList<?> l, Object value, int index,
                                                                boolean selected, boolean focus) {
            putClientProperty("html.disable", Boolean.TRUE);
            return super.getListCellRendererComponent(l, text(value), index, selected, focus);
        }
    }

    // ================================================================== text

    /** Text for one line: no breaks, no invisible characters, bounded. */
    static String oneLine(String s) {
        if (s == null) return "";
        String cut = s.length() > MAX_LINE_CHARS ? s.substring(0, MAX_LINE_CHARS) + "…" : s;
        return shown(cut.replaceAll("\\s+", " "), false).trim();
    }

    private static String tip(String s) {
        String t = oneLine(s);
        return t.isEmpty() ? null : t.length() > 180 ? t.substring(0, 180) + "…" : t;
    }

    /**
     * Text as the screen shows it: bounded, and without characters that change how the rest is read
     * (direction overrides, zero-width characters, control characters). With {@code exact} they are written
     * out as {@code \}{@code uXXXX} instead of dropped, because the user is about to approve these bytes.
     */
    static String shown(String s, boolean exact) {
        if (s == null || s.isEmpty()) return "";
        StringBuilder sb = new StringBuilder(Math.min(s.length(), MAX_CHARS) + 64);
        int i = 0;
        while (i < s.length() && sb.length() < MAX_CHARS) {
            int cp = s.codePointAt(i);
            int next = i + Character.charCount(cp);
            int type = Character.getType(cp);
            boolean hidden = type == Character.CONTROL || type == Character.FORMAT
                    || type == Character.LINE_SEPARATOR || type == Character.PARAGRAPH_SEPARATOR
                    || type == Character.SURROGATE;
            if (cp == '\n' || cp == '\t' || !hidden) sb.appendCodePoint(cp);
            else if (cp == '\r' && next < s.length() && s.charAt(next) == '\n') { /* the line break follows */ }
            else if (exact) for (int k = i; k < next; k++) sb.append(String.format(Locale.ROOT, "\\u%04X", (int) s.charAt(k)));
            i = next;
        }
        String out = exact ? sb.toString() : Glyphs.clean(sb.toString());
        return i < s.length() ? out + "\n" + I18n.t("chat.ui.capped", s.length() - i) : out;
    }

    /** The start of a recorded message; the rest is counted, not decoded. */
    private static String shown(byte[] data) {
        int n = Math.min(data.length, MAX_CHARS);
        String s = shown(burp.ai.Redactor.redactHttp(new String(data, 0, n, StandardCharsets.UTF_8)), true);
        return n < data.length ? s + "\n" + I18n.t("chat.ui.capped", data.length - n) : s;
    }

    private static String severityText(String sev) {
        String s = sev == null ? "" : sev.trim().toLowerCase(Locale.ROOT);
        boolean known = s.equals("critical") || s.equals("high") || s.equals("medium") || s.equals("low");
        return I18n.t("task.ui.sev." + (known ? s : "info"));
    }

    // ================================================================== fonts, colours, buttons

    private static Font sized(float delta, int style) {
        Font f = UIManager.getFont("Label.font");
        if (f == null) f = new JLabel().getFont();
        return f.deriveFont(style, Math.max(10f, f.getSize2D() + delta));
    }

    // The scheme's accent colours are made for fills. As text on a light surface they are too pale to read.
    private static Color warnInk() { return ColorScheme.isDarkMode() ? ColorScheme.WARNING_ORANGE : new Color(0x9A5700); }
    private static Color okInk() { return ColorScheme.isDarkMode() ? ColorScheme.SUCCESS_GREEN : new Color(0x2E7D32); }
    private static Color errorInk() { return ColorScheme.isDarkMode() ? new Color(0xFF8A80) : new Color(0xC62828); }
    private static Color linkInk() { return ColorScheme.isDarkMode() ? new Color(0x64B5F6) : new Color(0x1565C0); }

    private static Color severityInk(String sev) {
        Color c = ColorScheme.getSeverityColor(sev);
        if (c == ColorScheme.SEVERITY_CRITICAL) return ColorScheme.isDarkMode() ? new Color(0xCE93D8) : c;
        if (c == ColorScheme.SEVERITY_HIGH) return errorInk();
        if (c == ColorScheme.SEVERITY_MEDIUM) return warnInk();
        if (c == ColorScheme.SEVERITY_LOW) return linkInk();
        return ColorScheme.TEXT_SECONDARY;
    }

    private static JButton button(String key, final Runnable action) {
        JButton b = new JButton(I18n.t(key));
        b.setFocusPainted(false);
        b.addActionListener(e -> action.run());
        return b;
    }

    /** The one button that moves things forward. Its colours follow whether it can be pressed. */
    private static JButton primary(String key, Runnable action) {
        JButton b = new JButton(I18n.t(key)) {
            @Override public void setEnabled(boolean on) {
                super.setEnabled(on);
                setBackground(on ? ColorScheme.PRIMARY_BLUE : null);
                setForeground(on ? Color.WHITE : null);
            }
        };
        b.setFont(sized(0f, Font.BOLD));
        b.setFocusPainted(false);
        b.addActionListener(e -> action.run());
        b.setEnabled(true);
        return b;
    }

    private static JButton link(String key, final Runnable action) {
        JButton b = new JButton(I18n.t(key));
        b.setFont(sized(-1f, Font.PLAIN));
        b.setForeground(linkInk());
        b.setBorder(new EmptyBorder(2, 4, 2, 4));
        b.setContentAreaFilled(false);
        b.setHorizontalAlignment(SwingConstants.LEADING);
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        b.addActionListener(e -> action.run());
        return b;
    }

    /** A label as wide as the gutter, so that whatever follows lines up with the text above it. */
    private static JLabel markLabel() {
        JLabel l = new JLabel();
        l.setPreferredSize(new Dimension(GUTTER, 18));
        l.setHorizontalAlignment(SwingConstants.LEADING);
        return l;
    }

    // ================================================================== layout: height follows width

    /** Something whose height depends on the width it gets (wrapped text, and whatever contains it). */
    private interface Flow {
        int heightFor(int width);
    }

    private static int heightOf(Component c, int width) {
        return c instanceof Flow ? ((Flow) c).heightFor(Math.max(1, width)) : c.getPreferredSize().height;
    }

    /** Children below each other, each as wide as the stack; the column is centred when there is room to spare. */
    private static class Stack extends JPanel implements Flow {
        private final int gap;
        private final int maxWidth;

        Stack(int gap, int maxWidth) {
            super(null);
            this.gap = gap;
            this.maxWidth = maxWidth;
            setOpaque(false);
        }

        private int inner(int width) {
            Insets in = getInsets();
            int w = Math.max(1, width - in.left - in.right);
            return maxWidth > 0 ? Math.min(w, maxWidth) : w;
        }

        @Override public int heightFor(int width) {
            Insets in = getInsets();
            int w = inner(width), h = 0;
            for (Component c : getComponents()) {
                if (c.isVisible()) h += heightOf(c, w) + (h > 0 ? gap : 0);
            }
            return h + in.top + in.bottom;
        }

        @Override public void doLayout() {
            Insets in = getInsets();
            int w = inner(getWidth());
            int x = in.left + Math.max(0, (getWidth() - in.left - in.right - w) / 2);
            int y = in.top;
            for (Component c : getComponents()) {
                if (!c.isVisible()) continue;
                int h = heightOf(c, w);
                c.setBounds(x, y, w, h);
                y += h + gap;
            }
        }

        @Override public Dimension getPreferredSize() {
            int w = getParent() instanceof JViewport ? getParent().getWidth() : getWidth();
            if (w <= 0) w = 400;
            return new Dimension(w, heightFor(w));
        }

        @Override public Dimension getMinimumSize() { return new Dimension(0, 0); }
    }

    /** Something fixed, something that takes the rest, something fixed. */
    private static final class Row extends JPanel implements Flow {
        private final int gap;
        private final Component west, centre, east;
        /** Line up at the top instead of the middle. */
        boolean top;

        Row(int gap, Component west, Component centre, Component east) {
            super(null);
            this.gap = gap;
            this.west = west;
            this.centre = centre;
            this.east = east;
            setOpaque(false);
            if (west != null) add(west);
            add(centre);
            if (east != null) add(east);
        }

        private int side(Component c) { return c == null || !c.isVisible() ? 0 : c.getPreferredSize().width + gap; }

        @Override public int heightFor(int width) {
            Insets in = getInsets();
            int h = heightOf(centre, width - in.left - in.right - side(west) - side(east));
            if (west != null) h = Math.max(h, west.getPreferredSize().height);
            if (east != null) h = Math.max(h, east.getPreferredSize().height); // also while hidden: no jumping
            return h + in.top + in.bottom;
        }

        @Override public void doLayout() {
            Insets in = getInsets();
            int h = getHeight() - in.top - in.bottom;
            int l = side(west), r = side(east);
            int w = Math.max(0, getWidth() - in.left - in.right - l - r);
            place(west, in.left, l - gap, in.top, h);
            place(east, getWidth() - in.right - r + gap, r - gap, in.top, h);
            int ch = Math.min(h, heightOf(centre, w));
            centre.setBounds(in.left + l, in.top + (top ? 0 : (h - ch) / 2), w, ch);
        }

        private void place(Component c, int x, int w, int y, int h) {
            if (c == null) return;
            int ph = Math.min(h, c.getPreferredSize().height);
            c.setBounds(x, y + (top ? 0 : (h - ph) / 2), Math.max(0, w), ph);
        }

        @Override public Dimension getPreferredSize() {
            int w = getWidth() > 0 ? getWidth() : 400;
            return new Dimension(w, heightFor(w));
        }
    }

    /** Two blocks side by side, or below each other when that would make them too narrow. */
    private static final class Columns extends JPanel implements Flow {
        private static final int GAP = 12, NARROW = 560;
        private final Component a, b;

        Columns(Component a, Component b) {
            super(null);
            this.a = a;
            this.b = b;
            setOpaque(false);
            add(a);
            add(b);
        }

        @Override public int heightFor(int w) {
            if (w < NARROW) return heightOf(a, w) + GAP + heightOf(b, w);
            return Math.max(heightOf(a, (w - GAP) / 2), heightOf(b, (w - GAP) / 2));
        }

        @Override public void doLayout() {
            int w = getWidth(), half = (w - GAP) / 2;
            if (w < NARROW) {
                a.setBounds(0, 0, w, heightOf(a, w));
                b.setBounds(0, a.getHeight() + GAP, w, heightOf(b, w));
            } else {
                a.setBounds(0, 0, half, heightOf(a, half));
                b.setBounds(half + GAP, 0, half, heightOf(b, half));
            }
        }

        @Override public Dimension getPreferredSize() {
            int w = getWidth() > 0 ? getWidth() : 400;
            return new Dimension(w, heightFor(w));
        }
    }

    /** A stack on a tinted ground, with the coloured edge this extension marks findings with. */
    private static final class Band extends Stack {
        private final Color fill, line;
        Color bar;

        Band(Color fill, Color bar, Color line) {
            super(0, 0);
            this.fill = fill;
            this.bar = bar;
            this.line = line;
        }

        @Override protected void paintComponent(Graphics g) {
            g.setColor(fill);
            g.fillRect(0, 0, getWidth(), getHeight());
            if (line != null) {
                g.setColor(line);
                g.drawRect(0, 0, getWidth() - 1, getHeight() - 1);
            }
            if (bar != null) {
                g.setColor(bar);
                g.fillRect(0, 0, 4, getHeight());
            }
        }
    }

    /** What was done, and in what is left of the line how it went. */
    private static final class HeadLine extends JPanel {
        private final PlainLabel title = new PlainLabel();
        private final PlainLabel outcome = new PlainLabel();

        HeadLine() {
            super(null);
            setOpaque(false);
            title.setFont(sized(0f, Font.PLAIN));
            title.setForeground(ColorScheme.TEXT_PRIMARY);
            add(title);
            add(outcome);
        }

        void set(String what, String how, Color ink) {
            title.setText(what);
            title.setToolTipText(tip(what));
            outcome.setText(how);
            outcome.setToolTipText(tip(how));
            outcome.setForeground(ink);
            revalidate();
            repaint();
        }

        @Override public Dimension getPreferredSize() {
            Dimension t = title.getPreferredSize(), o = outcome.getPreferredSize();
            return new Dimension(t.width + 14 + o.width, Math.max(18, Math.max(t.height, o.height)));
        }

        @Override public void doLayout() {
            int w = getWidth(), h = getHeight();
            int o = outcome.getText().isEmpty() ? 0 : outcome.getPreferredSize().width + 14;
            int t = Math.min(title.getPreferredSize().width, Math.max(w - o, w * 6 / 10));
            title.setBounds(0, 0, t, h);
            outcome.setBounds(t + 14, 0, Math.max(0, w - t - 14), h);
        }
    }

    // ================================================================== text components

    /** Read-only wrapping text that can be selected and copied, and is never read as HTML. */
    private static class WrapArea extends JTextArea implements Flow {
        private int knownWidth = -1, knownHeight;

        WrapArea(String text) {
            setEditable(false);
            setLineWrap(true);
            setWrapStyleWord(true);
            setOpaque(false);
            setBorder(null);
            setFont(sized(0f, Font.PLAIN));
            // Without this every update would scroll the feed to this text.
            if (getCaret() instanceof DefaultCaret) ((DefaultCaret) getCaret()).setUpdatePolicy(DefaultCaret.NEVER_UPDATE);
            setFocusTraversalKeys(KeyboardFocusManager.FORWARD_TRAVERSAL_KEYS, null);
            setFocusTraversalKeys(KeyboardFocusManager.BACKWARD_TRAVERSAL_KEYS, null);
            set(text);
        }

        /** Set the text when it differs, so a selection survives a redraw. */
        final void set(String text) {
            if (!text.equals(getText())) setText(text);
        }

        @Override public void invalidate() {
            knownWidth = -1;
            super.invalidate();
        }

        @Override public int heightFor(int width) {
            if (width == knownWidth) return knownHeight;
            Insets in = getInsets();
            javax.swing.text.View v = getUI().getRootView(this);
            v.setSize(Math.max(1, width - in.left - in.right), Float.MAX_VALUE);
            knownHeight = (int) Math.ceil(v.getPreferredSpan(javax.swing.text.View.Y_AXIS)) + in.top + in.bottom;
            knownWidth = width;
            return knownHeight;
        }

        @Override public Dimension getPreferredSize() {
            int w = getParent() instanceof JViewport ? getParent().getWidth() : getWidth();
            if (w <= 0) w = 400;
            return new Dimension(w, heightFor(w));
        }
    }

    /** Exact text in a fixed-width face, wrapped so that nothing can hide to the right; tall ones scroll. */
    private static final class MonoBox extends JScrollPane implements Flow {
        private final WrapArea area;
        private final int maxHeight;

        MonoBox(String text, int maxHeight) {
            super(VERTICAL_SCROLLBAR_AS_NEEDED, HORIZONTAL_SCROLLBAR_NEVER);
            this.maxHeight = maxHeight;
            area = new WrapArea(text);
            area.setWrapStyleWord(false);
            area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, Math.round(sized(-1f, Font.PLAIN).getSize2D())));
            area.setForeground(ColorScheme.CONSOLE_FG);
            area.setBackground(ColorScheme.CONSOLE_BG);
            area.setOpaque(true);
            area.setBorder(new EmptyBorder(7, 9, 7, 9));
            setViewportView(area);
            getViewport().setBackground(ColorScheme.CONSOLE_BG);
            setBorder(BorderFactory.createLineBorder(ColorScheme.BORDER_LIGHT));
            getVerticalScrollBar().setUnitIncrement(16);
            passWheelOn(this);
        }

        @Override public int heightFor(int w) { return Math.min(maxHeight, area.heightFor(w - 2) + 2); }
    }

    /** Shows its content at full height up to a limit, then scrolls. */
    private static final class CappedScroll extends JScrollPane implements Flow {
        private final Stack body;
        private final int maxHeight;

        CappedScroll(Stack body, int maxHeight) {
            super(body, VERTICAL_SCROLLBAR_AS_NEEDED, HORIZONTAL_SCROLLBAR_NEVER);
            this.body = body;
            this.maxHeight = maxHeight;
            setBorder(null);
            setOpaque(false);
            getViewport().setOpaque(false);
            getVerticalScrollBar().setUnitIncrement(16);
        }

        @Override public int heightFor(int w) { return Math.min(maxHeight, body.heightFor(w)); }
    }

    /** The message box: two lines at rest, growing with the text up to eight. */
    private static final class GrowingScroll extends JScrollPane implements Flow {
        private final JTextArea area;

        GrowingScroll(JTextArea area) {
            super(area, VERTICAL_SCROLLBAR_AS_NEEDED, HORIZONTAL_SCROLLBAR_NEVER);
            this.area = area;
        }

        @Override public int heightFor(int w) {
            Insets in = getInsets(), a = area.getInsets();
            javax.swing.text.View v = area.getUI().getRootView(area);
            v.setSize(Math.max(1, w - in.left - in.right - a.left - a.right), Float.MAX_VALUE);
            int line = area.getFontMetrics(area.getFont()).getHeight();
            int text = (int) Math.ceil(v.getPreferredSpan(javax.swing.text.View.Y_AXIS));
            return Math.max(2 * line, Math.min(8 * line, text)) + in.top + in.bottom + a.top + a.bottom;
        }
    }

    /** At its end (or with nothing to scroll) an inner box hands the wheel to the feed around it. */
    private static void passWheelOn(final JScrollPane inner) {
        final java.awt.event.MouseWheelListener[] own = inner.getMouseWheelListeners();
        for (java.awt.event.MouseWheelListener l : own) inner.removeMouseWheelListener(l);
        inner.addMouseWheelListener(e -> {
            BoundedRangeModel m = inner.getVerticalScrollBar().getModel();
            boolean stuck = e.getWheelRotation() < 0 ? m.getValue() <= m.getMinimum()
                    : m.getValue() + m.getExtent() >= m.getMaximum();
            Container outer = SwingUtilities.getAncestorOfClass(JScrollPane.class, inner);
            if (stuck && outer != null) {
                outer.dispatchEvent(SwingUtilities.convertMouseEvent(inner, e, outer));
            } else {
                for (java.awt.event.MouseWheelListener l : own) l.mouseWheelMoved(e);
            }
        });
    }

    private static void paintHint(JComponent c, Graphics g, String hint) {
        Insets in = c.getInsets();
        FontMetrics fm = c.getFontMetrics(c.getFont());
        Graphics2D g2 = (Graphics2D) g.create();
        Object aa = Toolkit.getDefaultToolkit().getDesktopProperty("awt.font.desktophints");
        if (aa instanceof Map) g2.addRenderingHints((Map<?, ?>) aa);
        else g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        g2.setColor(ColorScheme.isDarkMode() ? new Color(0x9A9A9A) : new Color(0x707070));
        int y = c instanceof JTextArea ? in.top + fm.getAscent()
                : in.top + (c.getHeight() - in.top - in.bottom - fm.getHeight()) / 2 + fm.getAscent();
        g2.drawString(hint, in.left, y);
        g2.dispose();
    }

    private static final class HintArea extends JTextArea {
        private final String hint;
        HintArea(String hint) { this.hint = hint; }
        @Override protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            if (getDocument().getLength() == 0) paintHint(this, g, hint);
        }
    }

    private static final class Hinted extends JTextField {
        private final String hint;
        Hinted(String hint) { this.hint = hint; }
        @Override protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            if (getDocument().getLength() == 0) paintHint(this, g, hint);
        }
    }

    private static final class Typed implements DocumentListener {
        private final Runnable then;
        Typed(Runnable then) { this.then = then; }
        @Override public void insertUpdate(DocumentEvent e) { then.run(); }
        @Override public void removeUpdate(DocumentEvent e) { then.run(); }
        @Override public void changedUpdate(DocumentEvent e) { }
    }

    /** A state mark, drawn so that it never depends on a font having the glyph. Shape and colour both differ. */
    private static final class Mark implements Icon {
        enum Kind { NONE, OK, RUNNING, WAITING, FAILED, REJECTED, CANCELLED, UNREAD, GROUP }

        static final int S = 14;
        private final Kind kind;

        Mark(Kind kind) { this.kind = kind; }

        static Kind of(Entry.State s) {
            switch (s) {
                case OK:
                case APPROVED:  return Kind.OK;
                case RUNNING:   return Kind.RUNNING;
                case WAITING:   return Kind.WAITING;
                case FAILED:    return Kind.FAILED;
                case REJECTED:  return Kind.REJECTED;
                case CANCELLED: return Kind.CANCELLED;
                default:        return Kind.NONE;
            }
        }

        @Override public int getIconWidth() { return S; }
        @Override public int getIconHeight() { return S; }

        @Override public void paintIcon(Component c, Graphics g, int x, int y) {
            if (kind == Kind.NONE) return;
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
            g2.translate(x, y);
            BasicStroke pen = new BasicStroke(1.7f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND);
            Color quiet = ColorScheme.TEXT_DISABLED;
            switch (kind) {
                case OK:
                    disc(g2, ColorScheme.SUCCESS_GREEN, pen);
                    g2.drawPolyline(new int[]{4, 6, 10}, new int[]{7, 9, 5}, 3);
                    break;
                case RUNNING:
                    disc(g2, ColorScheme.PRIMARY_BLUE, pen);
                    g2.fillOval(5, 5, 4, 4);
                    break;
                case WAITING:
                    disc(g2, ColorScheme.WARNING_ORANGE, pen);
                    g2.drawLine(7, 4, 7, 7);
                    g2.fillOval(6, 9, 2, 2);
                    break;
                case FAILED:
                    disc(g2, ColorScheme.ERROR_RED, pen);
                    g2.drawLine(5, 5, 9, 9);
                    g2.drawLine(9, 5, 5, 9);
                    break;
                case REJECTED:
                    g2.setColor(quiet);
                    g2.setStroke(new BasicStroke(1.4f));
                    g2.drawOval(1, 1, S - 2, S - 2);
                    g2.setStroke(pen);
                    g2.drawLine(4, 7, 10, 7);
                    break;
                case CANCELLED:
                    disc(g2, quiet, pen);
                    g2.fillRect(5, 5, 4, 4);
                    break;
                case UNREAD:
                    g2.setColor(ColorScheme.PRIMARY_BLUE);
                    g2.fillOval(3, 3, 8, 8);
                    break;
                default: // GROUP: a short stack of lines
                    g2.setColor(quiet);
                    g2.setStroke(pen);
                    for (int i = 3; i <= 11; i += 4) g2.drawLine(2, i, 12, i);
                    break;
            }
            g2.dispose();
        }

        private static void disc(Graphics2D g2, Color fill, BasicStroke pen) {
            g2.setColor(fill);
            g2.fillOval(0, 0, S, S);
            g2.setColor(Color.WHITE);
            g2.setStroke(pen);
        }
    }
}
