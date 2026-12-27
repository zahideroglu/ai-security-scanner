package burp;

import burp.ai.Redactor;
import burp.i18n.I18n;
import burp.report.ReproExporter;
import burp.report.ReproStep;
import burp.task.AiReadiness;
import burp.task.ManualTarget;
import burp.task.ScanTask;
import burp.task.TaskBoard;
import burp.task.TaskListener;
import burp.task.TaskOptions;
import burp.task.TaskPlan;
import burp.task.TaskStep;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * The task screen: one target, one task, one place to look.
 *
 * <p>Idle, it is a start card — target, mode, the plan that will run, one Start button. Running, it shows
 * the steps moving on their own, the line being worked on, and the findings as they are verified. It replaces
 * the launch that opened up to three confirmation dialogs and a tab per campaign.
 *
 * <p>Everything it knows comes from a {@link TaskBoard}; this class only draws it. Text that originates
 * outside the extension (the target's responses, the model's words) is shown as plain text — never parsed
 * as HTML by Swing.
 *
 * @author Zahid Eroglu
 */
public class TaskPanel extends JPanel {

    /** What the screen needs from the extension. */
    public interface Host {
        /** Hosts the user can pick, best choice first. Called off the EDT. */
        List<Target> targets();

        /**
         * The target for an address the user typed, with a plain GET as its starting request. Sends nothing.
         * Null when no request can be built for it. EDT.
         */
        default Target manual(ManualTarget address) { return null; }

        /** The facts the start card states. Called on the EDT; must be quick. */
        Facts facts();

        /**
         * Build (do not start) the task for {@code target}. Asks the user whatever must still be confirmed;
         * returns null when they decline, and nothing is started.
         */
        ScanTask prepare(Target target, boolean testEnv, TaskListener listener);

        void openFindings();

        /**
         * Open the finding's evidence in Repeater (its reproduction bundle, else its recorded request), as the
         * Findings tab does. Returns how many Repeater tabs were opened; 0 when there was nothing to send.
         */
        int sendToRepeater(Finding finding);

        /** Put {@code text} on the system clipboard. */
        void copyToClipboard(String text);

        /**
         * Ask the user to confirm, then mark {@code finding} as a false positive the way the Findings tab does
         * (so both views agree). Returns true when it was marked; false when the user declined.
         */
        boolean markFalsePositive(Finding finding);

        void openIdentities();

        void openSettings();

        /**
         * Check the AI connection once, blocking — never called on the EDT. With {@code force} false a fresh
         * result for the current settings is returned instead of a new probe. Null when there is nothing to
         * check (no model configured).
         */
        default AiReadiness.Probe checkAi(boolean force) { return null; }
    }

    /** One selectable target: a host and the captured request the task starts from. */
    public static final class Target {
        public final String label;
        public final IHttpRequestResponse seed;
        public final boolean inScope;
        /** The address the user typed; null for a target that comes from captured traffic. */
        public final ManualTarget manual;

        public Target(String label, IHttpRequestResponse seed, boolean inScope) {
            this(label, seed, inScope, null);
        }

        public Target(String label, IHttpRequestResponse seed, boolean inScope, ManualTarget manual) {
            this.label = label == null ? "" : label;
            this.seed = seed;
            this.inScope = inScope;
            this.manual = manual;
        }

        /** Captured traffic (or a typed address) of the same scheme, host and port as {@code address}? */
        boolean isAt(ManualTarget address) {
            if (manual != null) return address.sameOrigin(manual.protocol, manual.host, manual.port);
            IHttpService s = seed == null ? null : seed.getHttpService();
            return s != null && address.sameOrigin(s.getProtocol(), s.getHost(), s.getPort());
        }
    }

    /** What the start card says about the setup. */
    public static final class Facts {
        public final int loginProfiles;
        public final int savedSessions;
        /** e.g. "local · qwen3.5:35b"; null when no AI is configured. */
        public final String aiLabel;
        public final boolean heuristic;
        /** What a call is missing when {@link #aiLabel} is null (key / model / URL); empty when unknown. */
        public final java.util.Set<AiReadiness.Piece> aiMissing;
        /** The fresh connection check for the configured model; null when there is none. */
        public final AiReadiness.Probe aiProbe;
        /** The host can check the connection ({@link Host#checkAi}): the card offers it and Start uses it. */
        public final boolean aiCheckable;

        /** Facts from a host that cannot check the connection. */
        public Facts(int loginProfiles, int savedSessions, String aiLabel, boolean heuristic) {
            this(loginProfiles, savedSessions, aiLabel, heuristic, null, null, false);
        }

        public Facts(int loginProfiles, int savedSessions, String aiLabel, boolean heuristic,
                     java.util.Set<AiReadiness.Piece> aiMissing, AiReadiness.Probe aiProbe) {
            this(loginProfiles, savedSessions, aiLabel, heuristic, aiMissing, aiProbe, true);
        }

        private Facts(int loginProfiles, int savedSessions, String aiLabel, boolean heuristic,
                      java.util.Set<AiReadiness.Piece> aiMissing, AiReadiness.Probe aiProbe, boolean aiCheckable) {
            this.loginProfiles = loginProfiles;
            this.savedSessions = savedSessions;
            this.aiLabel = aiLabel;
            this.heuristic = heuristic;
            this.aiMissing = aiMissing == null || aiMissing.isEmpty()
                    ? java.util.Collections.<AiReadiness.Piece>emptySet()
                    : java.util.Collections.unmodifiableSet(java.util.EnumSet.copyOf(aiMissing));
            this.aiProbe = aiLabel == null ? null : aiProbe;
            this.aiCheckable = aiCheckable;
        }

        /** A model is configured, and no fresh check says it is unreachable. */
        boolean aiUsable() { return aiLabel != null && (aiProbe == null || aiProbe.reachable()); }

        /** A model is configured, but the fresh check failed. */
        boolean aiUnreachable() { return aiLabel != null && aiProbe != null && !aiProbe.reachable(); }
    }

    private static final String CARD_START = "start";
    private static final String CARD_RUN = "run";
    private static final int STEPS_WIDTH = 360;
    private static final int START_WIDTH = 640;

    private final Host host;
    private final TaskBoard board = new TaskBoard();
    private final AtomicBoolean renderQueued = new AtomicBoolean();
    private int pendingLoads;               // EDT only
    private TaskBoard.Phase drawnPhase;     // EDT only
    private final Timer clock;
    private volatile ScanTask task;
    private volatile boolean stopRequested;
    private String logTag = "task";

    private final CardLayout cards = new CardLayout();
    private final JPanel deck = new JPanel(cards);

    // start card
    private JComboBox<Target> targetCombo;
    private JButton refreshBtn;
    private PlainLabel targetHint;
    private JRadioButton readOnlyRadio;
    private JRadioButton testEnvRadio;
    private JPanel planBox;
    private JPanel factsBox;
    private JButton startBtn;
    private Target preselect;
    /** Addresses the user typed in this session, newest first. They stay in the list across refreshes. EDT only. */
    private final List<Target> typedTargets = new ArrayList<>();
    /** The text part of {@link #targetCombo}: what it says is what will be scanned. */
    private JTextField targetField;
    /** Why the typed address was refused (i18n key); null when there is nothing to say. */
    private String manualProblem;
    /** A connection check is running (EDT only): Start waits for it. */
    private boolean aiChecking;

    // run card
    private PlainLabel targetLabel;
    private Chip modeChip;
    private PlainLabel clockLabel;
    private JButton stopBtn;
    private JButton newBtn;
    private PlainLabel stateLabel;
    private JProgressBar progress;
    private JPanel stepsBox;
    private final List<StepRow> stepRows = new ArrayList<>();
    private PlainLabel nowTitle;
    private JTextArea nowArea;
    private JTextArea logArea;
    private long renderedLines = -1;
    private PlainLabel confirmedChip;
    private PlainLabel reviewChip;
    private PlainLabel noFindings;
    private DefaultListModel<Shown> findingsModel;
    private JList<Shown> findingsList;
    private JScrollPane findingsScroll;
    /** True while the shelf's list is being refilled: its selection events are not the user's. */
    private boolean refilling;

    // finding detail (under the shelf; only while a finding is selected)
    private JPanel detailBox;
    private PlainLabel detailTitle;
    private JTextArea detailWhy;
    private JPanel detailEvidence;
    private PlainLabel actionStatus;
    private JButton curlBtn;
    private Finding shownFinding;

    public TaskPanel(Host host) {
        if (host == null) throw new IllegalArgumentException("host is required");
        this.host = host;
        setLayout(new BorderLayout());
        add(deck, BorderLayout.CENTER);
        clock = new Timer(1000, e -> renderClock());
        clock.setRepeats(true);
        board.setOnChange(this::queueRender);
        buildUi();
        // A finding marked as a false positive in the Findings tab leaves this shelf when the user comes back.
        addComponentListener(new ComponentAdapter() {
            @Override public void componentShown(ComponentEvent e) { queueRender(); }
        });
    }

    // ================================================================== public API

    /** The board this screen draws (also the listener a task reports to). */
    public TaskBoard board() { return board; }

    public boolean isTaskRunning() {
        ScanTask t = task;
        return t != null && t.isRunning();
    }

    /**
     * Show the start card with {@code target} selected (from the right-click menu). Returns false, and
     * changes nothing, while a task is running.
     */
    public boolean offer(Target target) {
        if (board.phase() == TaskBoard.Phase.RUNNING) return false;
        preselect = target;
        board.reset();
        refreshTargets();
        return true;
    }

    /** Re-read the texts after a language switch; a running task keeps running. */
    public void applyLanguage() {
        buildUi();
    }

    /** Stop the clock (extension unload). The task itself is stopped by the run control. */
    public void dispose() {
        clock.stop();
    }

    // ================================================================== building

    private void buildUi() {
        deck.removeAll();
        stepRows.clear();
        renderedLines = -1;
        shownFinding = null;
        deck.add(buildStartCard(), CARD_START);
        deck.add(buildRunCard(), CARD_RUN);
        render();
        if (board.phase() == TaskBoard.Phase.IDLE) refreshTargets();
        revalidate();
        repaint();
    }

    private Font base() {
        Font f = UIManager.getFont("Label.font");
        return f != null ? f : new JLabel().getFont();
    }

    private Font sized(float delta, int style) {
        Font f = base();
        return f.deriveFont(style, Math.max(10f, f.getSize2D() + delta));
    }

    // ------------------------------------------------------------------ start card

    private JComponent buildStartCard() {
        JPanel card = new Column(START_WIDTH);

        PlainLabel title = new PlainLabel(I18n.t("task.ui.new.title"));
        title.setFont(sized(7f, Font.BOLD));
        card.add(left(title));
        card.add(Box.createVerticalStrut(4));
        PlainLabel sub = new PlainLabel(I18n.t("task.ui.new.sub"));
        sub.setForeground(ColorScheme.TEXT_SECONDARY);
        card.add(left(sub));
        card.add(Box.createVerticalStrut(22));

        // target
        card.add(left(sectionLabel(I18n.t("task.ui.target"))));
        card.add(Box.createVerticalStrut(6));
        // One field: pick a captured host from its list, or type an address over it.
        targetCombo = new JComboBox<>(new TargetModel());
        targetCombo.setRenderer(new TargetRenderer());
        targetCombo.setEditor(new TargetEditor());
        targetCombo.setEditable(true);
        targetField = (JTextField) targetCombo.getEditor().getEditorComponent();
        for (JComponent c : new JComponent[]{targetCombo, targetField}) {
            c.putClientProperty("JTextField.placeholderText", I18n.t("task.ui.manual.placeholder"));
            c.setToolTipText(I18n.t("task.ui.manual.tip"));
            c.getAccessibleContext().setAccessibleName(I18n.t("task.ui.target"));
        }
        targetField.getDocument().addDocumentListener(new javax.swing.event.DocumentListener() {
            @Override public void insertUpdate(javax.swing.event.DocumentEvent e) { typedChanged(); }
            @Override public void removeUpdate(javax.swing.event.DocumentEvent e) { typedChanged(); }
            @Override public void changedUpdate(javax.swing.event.DocumentEvent e) { }
        });
        targetCombo.addActionListener(e -> {
            // "Edited" is Enter, or the focus leaving the field; anything else is a choice from the list.
            if ("comboBoxEdited".equals(e.getActionCommand())) takeTyped();
            else renderStartState();
        });
        refreshBtn = new JButton(I18n.t("task.ui.target.refresh"));
        refreshBtn.setToolTipText(I18n.t("task.ui.target.refresh.tip"));
        refreshBtn.setFocusPainted(false);
        refreshBtn.addActionListener(e -> refreshTargets());
        JPanel targetRow = new JPanel(new BorderLayout(8, 0));
        targetRow.setOpaque(false);
        targetRow.add(targetCombo, BorderLayout.CENTER);
        targetRow.add(refreshBtn, BorderLayout.EAST);
        card.add(left(targetRow));
        card.add(Box.createVerticalStrut(5));
        targetHint = new PlainLabel(" ");
        targetHint.setFont(sized(-1f, Font.PLAIN));
        targetHint.setForeground(ColorScheme.TEXT_SECONDARY);
        card.add(left(targetHint));
        card.add(Box.createVerticalStrut(18));

        // mode
        card.add(left(sectionLabel(I18n.t("task.ui.mode"))));
        card.add(Box.createVerticalStrut(4));
        readOnlyRadio = new JRadioButton(I18n.t("task.ui.mode.readonly"), true);
        testEnvRadio = new JRadioButton(I18n.t("task.ui.mode.testenv"), false);
        ButtonGroup g = new ButtonGroup();
        g.add(readOnlyRadio);
        g.add(testEnvRadio);
        card.add(left(modeOption(readOnlyRadio, I18n.t("task.ui.mode.readonly.desc"))));
        card.add(Box.createVerticalStrut(2));
        card.add(left(modeOption(testEnvRadio, I18n.t("task.ui.mode.testenv.desc"))));
        card.add(Box.createVerticalStrut(18));

        // plan
        card.add(left(sectionLabel(I18n.t("task.ui.plan"))));
        card.add(Box.createVerticalStrut(6));
        planBox = new Column(0);
        card.add(planBox);
        card.add(Box.createVerticalStrut(14));

        // facts
        factsBox = new Column(0);
        card.add(factsBox);
        card.add(Box.createVerticalStrut(20));

        startBtn = new JButton(I18n.t("task.ui.start"));
        startBtn.setFont(sized(1f, Font.BOLD));
        startBtn.setBackground(ColorScheme.PRIMARY_BLUE);
        startBtn.setForeground(Color.WHITE);
        startBtn.setFocusPainted(false);
        startBtn.setBorder(new EmptyBorder(9, 44, 9, 44));
        startBtn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        startBtn.addActionListener(e -> startClicked());
        JPanel startRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        startRow.setOpaque(false);
        startRow.add(startBtn);
        card.add(left(startRow));

        // Fixed-width column, pinned to the top-centre of whatever space the tab has.
        JPanel wrap = new JPanel(new GridBagLayout());
        GridBagConstraints c = new GridBagConstraints();
        c.gridx = 0; c.gridy = 0; c.weightx = 1; c.weighty = 1;
        c.anchor = GridBagConstraints.NORTH;
        c.insets = new Insets(34, 20, 20, 20);
        wrap.add(card, c);
        JScrollPane scroll = new JScrollPane(wrap);
        scroll.setBorder(null);
        scroll.getVerticalScrollBar().setUnitIncrement(16);
        return scroll;
    }

    private JComponent modeOption(JRadioButton radio, String description) {
        radio.setOpaque(false);
        radio.setFocusPainted(false);
        radio.setFont(sized(0f, Font.BOLD));
        PlainLabel d = new PlainLabel(description);
        d.setFont(sized(-1f, Font.PLAIN));
        d.setForeground(ColorScheme.TEXT_SECONDARY);
        d.setBorder(new EmptyBorder(0, 6, 0, 0));
        JPanel row = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        row.setOpaque(false);
        row.add(radio);
        row.add(d);
        return row;
    }

    /** Upper case by the rules of the screen's language (Turkish i → İ). */
    private static String upper(String text) {
        return text.toUpperCase(I18n.isTr() ? new Locale("tr", "TR") : Locale.ROOT);
    }

    private PlainLabel sectionLabel(String text) {
        PlainLabel l = new PlainLabel(upper(text));
        l.setFont(sized(-2f, Font.BOLD));
        l.setForeground(ColorScheme.TEXT_SECONDARY);
        return l;
    }

    /** A vertical stack that is exactly as tall as what is in it, however that changes later. */
    private static class Column extends JPanel {
        private final int fixedWidth;

        Column(int fixedWidth) {
            this.fixedWidth = fixedWidth;
            setLayout(new BoxLayout(this, BoxLayout.Y_AXIS));
            setOpaque(false);
            setAlignmentX(Component.LEFT_ALIGNMENT);
        }

        @Override public Dimension getPreferredSize() {
            Dimension d = super.getPreferredSize();
            return fixedWidth > 0 ? new Dimension(fixedWidth, d.height) : d;
        }

        @Override public Dimension getMaximumSize() {
            return new Dimension(fixedWidth > 0 ? fixedWidth : Integer.MAX_VALUE, getPreferredSize().height);
        }
    }

    /** Left-align a child inside a vertical BoxLayout and let it use the full column width. */
    private static <T extends JComponent> T left(T c) {
        c.setAlignmentX(Component.LEFT_ALIGNMENT);
        Dimension p = c.getPreferredSize();
        c.setMaximumSize(new Dimension(Integer.MAX_VALUE, p.height));
        return c;
    }

    // ------------------------------------------------------------------ run card

    private JComponent buildRunCard() {
        JPanel root = new JPanel(new BorderLayout());
        root.setBorder(new EmptyBorder(14, 16, 12, 16));

        // ---- header strip
        targetLabel = new PlainLabel(" ");
        targetLabel.setFont(sized(5f, Font.BOLD));
        modeChip = new Chip();
        modeChip.setFont(sized(-1f, Font.BOLD));
        JPanel who = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        who.setOpaque(false);
        who.add(targetLabel);
        who.add(modeChip);

        clockLabel = new PlainLabel("00:00");
        clockLabel.setFont(sized(1f, Font.PLAIN));
        clockLabel.setForeground(ColorScheme.TEXT_SECONDARY);
        stopBtn = new JButton(I18n.t("task.ui.stop"));
        stopBtn.setFocusPainted(false);
        stopBtn.addActionListener(e -> stopClicked());
        newBtn = new JButton(I18n.t("task.ui.newTask"));
        newBtn.setFocusPainted(false);
        newBtn.addActionListener(e -> {
            preselect = null;
            board.reset();
            refreshTargets();
        });
        JPanel actions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        actions.setOpaque(false);
        actions.add(clockLabel);
        actions.add(stopBtn);
        actions.add(newBtn);

        JPanel line1 = new JPanel(new BorderLayout());
        line1.setOpaque(false);
        line1.add(who, BorderLayout.WEST);
        line1.add(actions, BorderLayout.EAST);

        stateLabel = new PlainLabel(" ");
        stateLabel.setForeground(ColorScheme.TEXT_SECONDARY);
        stateLabel.setBorder(new EmptyBorder(6, 10, 8, 0));
        progress = new JProgressBar(0, 1);
        progress.setBorderPainted(false);
        progress.setPreferredSize(new Dimension(10, 4));

        JPanel header = new JPanel(new BorderLayout());
        header.setOpaque(false);
        header.add(line1, BorderLayout.NORTH);
        header.add(stateLabel, BorderLayout.CENTER);
        header.add(progress, BorderLayout.SOUTH);
        root.add(header, BorderLayout.NORTH);

        // ---- steps (left)
        stepsBox = new JPanel();
        stepsBox.setLayout(new BoxLayout(stepsBox, BoxLayout.Y_AXIS));
        stepsBox.setOpaque(false);
        JPanel stepsHolder = new JPanel(new BorderLayout());
        stepsHolder.setOpaque(false);
        stepsHolder.add(stepsBox, BorderLayout.NORTH);
        JScrollPane stepsScroll = new JScrollPane(stepsHolder,
                ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED, ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        stepsScroll.setBorder(null);
        stepsScroll.setOpaque(false);
        stepsScroll.getViewport().setOpaque(false);
        stepsScroll.setPreferredSize(new Dimension(STEPS_WIDTH, 100));

        // ---- now (right)
        nowTitle = sectionLabel(I18n.t("task.ui.now"));
        nowArea = plainArea();
        nowArea.setFont(sized(3f, Font.PLAIN));
        nowArea.setForeground(ColorScheme.TEXT_PRIMARY);
        nowArea.setRows(2);
        nowArea.setBorder(new EmptyBorder(8, 0, 12, 0));
        logArea = plainArea();
        logArea.setFont(sized(-1f, Font.PLAIN));
        logArea.setForeground(ColorScheme.TEXT_SECONDARY);
        JScrollPane logScroll = new JScrollPane(logArea,
                ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED, ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        logScroll.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, ColorScheme.BORDER_LIGHT));
        logScroll.setOpaque(false);
        logScroll.getViewport().setOpaque(false);
        logScroll.getVerticalScrollBar().setUnitIncrement(16);

        JPanel nowTop = new JPanel(new BorderLayout());
        nowTop.setOpaque(false);
        nowTop.add(nowTitle, BorderLayout.NORTH);
        nowTop.add(nowArea, BorderLayout.CENTER);
        JPanel now = new JPanel(new BorderLayout());
        now.setOpaque(false);
        now.setBorder(new EmptyBorder(12, 20, 0, 0));
        now.add(nowTop, BorderLayout.NORTH);
        now.add(logScroll, BorderLayout.CENTER);

        JPanel middle = new JPanel(new BorderLayout());
        middle.setOpaque(false);
        middle.setBorder(new EmptyBorder(4, 0, 0, 0));
        JPanel stepsWrap = new JPanel(new BorderLayout());
        stepsWrap.setOpaque(false);
        stepsWrap.setBorder(BorderFactory.createMatteBorder(0, 0, 0, 1, ColorScheme.BORDER_LIGHT));
        stepsWrap.add(stepsScroll, BorderLayout.CENTER);
        middle.add(stepsWrap, BorderLayout.WEST);
        middle.add(now, BorderLayout.CENTER);
        root.add(middle, BorderLayout.CENTER);

        // ---- findings shelf (bottom)
        PlainLabel fTitle = new PlainLabel(I18n.t("task.ui.findings"));
        fTitle.setFont(sized(2f, Font.BOLD));
        confirmedChip = new PlainLabel(" ");
        confirmedChip.setFont(sized(0f, Font.BOLD));
        reviewChip = new PlainLabel(" ");
        reviewChip.setFont(sized(0f, Font.BOLD));
        JPanel fLeft = new JPanel(new FlowLayout(FlowLayout.LEFT, 14, 0));
        fLeft.setOpaque(false);
        fLeft.add(fTitle);
        fLeft.add(confirmedChip);
        fLeft.add(reviewChip);
        JButton openBtn = new JButton(I18n.t("task.ui.findings.open"));
        openBtn.setFocusPainted(false);
        openBtn.addActionListener(e -> host.openFindings());
        JPanel fHead = new JPanel(new BorderLayout());
        fHead.setOpaque(false);
        fHead.setBorder(new EmptyBorder(10, 0, 8, 0));
        fHead.add(fLeft, BorderLayout.WEST);
        fHead.add(openBtn, BorderLayout.EAST);

        findingsModel = new DefaultListModel<>();
        findingsList = new JList<>(findingsModel);
        findingsList.setCellRenderer(new FindingRenderer());
        findingsList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        findingsList.setFixedCellHeight(34);
        findingsList.setBackground(ColorScheme.TABLE_BG);
        findingsList.addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting() && !refilling) showDetail(selectedFinding());
        });
        findingsList.addMouseListener(new MouseAdapter() {
            @Override public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2 && findingsList.getSelectedIndex() >= 0) host.openFindings();
            }
        });
        findingsScroll = new JScrollPane(findingsList);
        findingsScroll.setBorder(BorderFactory.createLineBorder(ColorScheme.BORDER_LIGHT));
        findingsScroll.setPreferredSize(new Dimension(100, 150)); // see fitShelfList()
        noFindings = new PlainLabel(" ");
        noFindings.setForeground(ColorScheme.TEXT_SECONDARY);
        noFindings.setBorder(new EmptyBorder(2, 14, 12, 0));

        JPanel shelfBody = new JPanel(new BorderLayout());
        shelfBody.setOpaque(false);
        shelfBody.add(noFindings, BorderLayout.NORTH);
        shelfBody.add(findingsScroll, BorderLayout.CENTER);
        shelfBody.add(buildDetail(), BorderLayout.SOUTH);
        JPanel shelf = new JPanel(new BorderLayout());
        shelf.setOpaque(false);
        shelf.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(1, 0, 0, 0, ColorScheme.BORDER_LIGHT), new EmptyBorder(0, 0, 0, 0)));
        shelf.add(fHead, BorderLayout.NORTH);
        shelf.add(shelfBody, BorderLayout.CENTER);
        root.add(shelf, BorderLayout.SOUTH);
        return root;
    }

    /** A read-only, wrapping text area: shows its text literally, whatever it contains. */
    private static JTextArea plainArea() {
        JTextArea a = new JTextArea();
        a.setEditable(false);
        a.setLineWrap(true);
        a.setWrapStyleWord(true);
        a.setOpaque(false);
        a.setFocusable(false);
        a.setBorder(null);
        return a;
    }

    /**
     * The selected finding, under the list it was picked from: why it is believed (the evidence, side by side
     * when the finding carries the owner / other account / control triple) and what can be done with it.
     * Hidden while nothing is selected.
     */
    private JComponent buildDetail() {
        detailTitle = new PlainLabel(" ");
        detailTitle.setFont(sized(1f, Font.BOLD));
        detailTitle.setForeground(ColorScheme.TEXT_PRIMARY);
        detailTitle.setMinimumSize(new Dimension(0, detailTitle.getPreferredSize().height));
        JButton closeBtn = new JButton(I18n.t("task.ui.act.close"));
        closeBtn.setFocusPainted(false);
        closeBtn.addActionListener(e -> findingsList.clearSelection());
        JPanel head = new JPanel(new BorderLayout(10, 0));
        head.setOpaque(false);
        head.add(detailTitle, BorderLayout.CENTER);
        head.add(closeBtn, BorderLayout.EAST);

        detailWhy = plainArea();
        detailWhy.setFont(sized(-1f, Font.PLAIN));
        detailWhy.setForeground(ColorScheme.TEXT_SECONDARY);
        detailWhy.setBorder(new EmptyBorder(6, 0, 8, 0));
        detailEvidence = new JPanel(new BorderLayout(0, 8));
        detailEvidence.setOpaque(false);
        JPanel middle = new JPanel(new BorderLayout());
        middle.setOpaque(false);
        middle.add(detailWhy, BorderLayout.NORTH);
        middle.add(detailEvidence, BorderLayout.CENTER);

        JButton repeaterBtn = actionButton("task.ui.act.repeater", this::sendShownToRepeater);
        curlBtn = actionButton("task.ui.act.curl", this::copyShownAsCurl);
        JButton noteBtn = actionButton("task.ui.act.note", this::copyShownNote);
        JButton fpBtn = actionButton("task.ui.act.fp", this::markShownFalsePositive);
        fpBtn.setToolTipText(I18n.t("task.ui.act.fp.tip"));
        actionStatus = new PlainLabel(" ");
        actionStatus.setFont(sized(-1f, Font.PLAIN));
        actionStatus.setForeground(ColorScheme.TEXT_SECONDARY);
        // A box, not a flow: the first button lines up with the text above it, and nothing wraps.
        JPanel acts = new JPanel();
        acts.setLayout(new BoxLayout(acts, BoxLayout.X_AXIS));
        acts.setOpaque(false);
        acts.setBorder(new EmptyBorder(8, 0, 0, 0));
        acts.add(repeaterBtn);
        acts.add(Box.createHorizontalStrut(8));
        acts.add(curlBtn);
        acts.add(Box.createHorizontalStrut(8));
        acts.add(noteBtn);
        acts.add(Box.createHorizontalStrut(8));
        acts.add(fpBtn);
        acts.add(Box.createHorizontalStrut(12));
        actionStatus.setMinimumSize(new Dimension(0, actionStatus.getPreferredSize().height));
        acts.add(actionStatus);
        acts.add(Box.createHorizontalGlue());

        detailBox = new JPanel(new BorderLayout());
        detailBox.setOpaque(false);
        detailBox.setBorder(new EmptyBorder(10, 0, 0, 0));
        detailBox.add(head, BorderLayout.NORTH);
        detailBox.add(middle, BorderLayout.CENTER);
        detailBox.add(acts, BorderLayout.SOUTH);
        detailBox.setVisible(false);
        return detailBox;
    }

    private JButton actionButton(String key, Runnable action) {
        JButton b = new JButton(I18n.t(key));
        b.setFocusPainted(false);
        b.addActionListener(e -> {
            try {
                action.run();
            } catch (RuntimeException ex) {
                actionStatus.setText(I18n.t("task.ui.act.failed"));
                ScanLogger.get().log(logTag, "shelf action failed: " + oneLine(String.valueOf(ex)));
            }
        });
        return b;
    }

    // ================================================================== start card behaviour

    /** A target list is still being fetched (its result has not reached the screen yet). EDT only. */
    boolean loadingTargets() { return pendingLoads > 0; }

    /** The phase the screen last drew, null before the first drawing. EDT only. */
    TaskBoard.Phase drawnPhase() { return drawnPhase; }

    private void refreshTargets() {
        if (targetCombo == null) return;
        pendingLoads++;
        refreshBtn.setEnabled(false);
        targetHint.setText(I18n.t("task.ui.target.loading"));
        Thread t = new Thread(() -> {
            List<Target> found;
            try {
                found = host.targets();
            } catch (RuntimeException e) {
                found = null;
            }
            final List<Target> list = found == null ? new ArrayList<Target>() : found;
            // The selection is read when the list arrives: an address typed meanwhile must not be lost.
            SwingUtilities.invokeLater(() -> fillTargets(list, preselect));
        }, "task-targets");
        t.setDaemon(true);
        t.start();
    }

    private void fillTargets(List<Target> list, Target wanted) {
        if (pendingLoads > 0) pendingLoads--;
        // Once a typed host has traffic of its own, its captured request (session, headers) is the better start.
        for (Target t : list) {
            if (t == null || t.seed == null) continue;
            for (int i = typedTargets.size() - 1; i >= 0; i--) {
                Target typed = typedTargets.get(i);
                if (!typed.manual.rootOnly() || !t.isAt(typed.manual)) continue;
                typedTargets.remove(i);
                if (wanted == typed) preselect = wanted = t;
            }
        }
        // A refresh keeps what the user picked in the meantime instead of jumping back to the offered target.
        Target before = selectedTarget();
        boolean movedAway = wanted != null && before != null && before != wanted
                && ((DefaultComboBoxModel<Target>) targetCombo.getModel()).getIndexOf(wanted) >= 0;
        TargetModel model = new TargetModel();
        Target select = null;
        if (wanted != null) {
            // The request the user right-clicked is the seed; it replaces that host's automatic pick.
            model.addElement(wanted);
            select = wanted;
        }
        for (Target t : typedTargets) if (t != wanted) model.addElement(t);
        for (Target t : list) {
            if (t == null || t.seed == null) continue;
            if (wanted != null && wanted.label.equals(t.label)) continue;
            model.addElement(t);
        }
        for (int i = 0; movedAway && i < model.getSize(); i++) {
            if (model.getElementAt(i).label.equals(before.label)) select = model.getElementAt(i);
        }
        // Text the user is still typing is not the list's to replace.
        String typing = typedAddress();
        String problem = manualProblem;
        boolean keep = !typing.isEmpty() && (before == null || !typing.equals(before.label));
        targetCombo.setModel(model);
        if (select != null) targetCombo.setSelectedItem(select);
        else if (model.getSize() > 0) targetCombo.setSelectedIndex(0);
        if (keep) {
            targetField.setText(typing);
            manualProblem = problem;
        }
        refreshBtn.setEnabled(!aiChecking);
        renderStartState();
    }

    private String typedAddress() { return targetField == null ? "" : targetField.getText().trim(); }

    /** The text changed: what was wrong with it no longer applies, and Start follows it. */
    private void typedChanged() {
        manualProblem = null;
        renderTargetHint();
        startBtnFollows();
    }

    private void startBtnFollows() {
        if (startBtn != null) startBtn.setEnabled(!aiChecking && !typedAddress().isEmpty());
    }

    /**
     * Turn the text in the field into the selected target: an entry of the list, or a new one for a typed
     * address. False, with the reason on the card and the text left as it is, when it is not an address a task
     * can start from. Sends nothing.
     */
    private boolean takeTyped() {
        if (aiChecking || board.phase() == TaskBoard.Phase.RUNNING) return false;
        String text = typedAddress();
        if (text.isEmpty()) return false;
        if (selectedTarget() != null) return true;
        Target found = null;
        for (int i = 0; found == null && i < targetCombo.getItemCount(); i++) {
            if (targetCombo.getItemAt(i).label.equalsIgnoreCase(text)) found = targetCombo.getItemAt(i);
        }
        try {
            ManualTarget address = found != null ? null : ManualTarget.parse(text);
            if (address != null && address.rootOnly()) found = listed(address);
            if (found == null) {
                found = host.manual(address);
                if (found == null || found.seed == null) throw new IllegalStateException("no request for the address");
                for (int i = typedTargets.size() - 1; i >= 0; i--) {
                    if (typedTargets.get(i).label.equals(found.label)) targetCombo.removeItem(typedTargets.remove(i));
                }
                typedTargets.add(0, found);
                targetCombo.insertItemAt(found, 0);
            }
        } catch (ManualTarget.Refused e) {
            manualProblem = e.key;
        } catch (RuntimeException e) {
            manualProblem = "task.ui.manual.invalid";
        }
        if (manualProblem != null) {
            renderTargetHint();
            return false;
        }
        preselect = found;
        targetCombo.setSelectedItem(found);
        targetCombo.getEditor().setItem(found); // the same entry again does not rewrite the text by itself
        renderStartState();
        return true;
    }

    /** The entry the list already has for a bare host: the same origin, or the same host when no scheme was typed. */
    private Target listed(ManualTarget address) {
        Target sameHost = null;
        for (int i = 0; i < targetCombo.getItemCount(); i++) {
            Target t = targetCombo.getItemAt(i);
            if (t.manual != null && !t.manual.rootOnly()) continue;
            if (t.isAt(address)) return t;
            IHttpService s = t.manual != null || t.seed == null ? null : t.seed.getHttpService();
            if (sameHost == null && s != null && !address.schemeTyped && address.defaultPort()
                    && address.host.equalsIgnoreCase(s.getHost()) && t.label.equalsIgnoreCase(address.host)) {
                sameHost = t;
            }
        }
        return sameHost;
    }

    private void renderTargetHint() {
        Target target = selectedTarget();
        boolean warn = false;
        String text = " ";
        if (manualProblem != null) {
            text = I18n.t(manualProblem);
            warn = true;
        } else if (target == null) {
            // Quiet while an address is being typed; otherwise say how to get a target.
            if (typedAddress().isEmpty()) {
                text = I18n.t(targetCombo.getItemCount() == 0 ? "task.ui.target.empty" : "task.ui.manual.tip");
            }
        } else if (!target.inScope) {
            text = I18n.t(target.manual != null ? "task.ui.manual.outOfScope" : "task.ui.target.outOfScope");
            warn = true;
        }
        targetHint.setText(text);
        targetHint.setForeground(warn ? ColorScheme.WARNING_ORANGE : ColorScheme.TEXT_SECONDARY);
    }

    /** The list's selection, as long as the field still says so; null while something else is typed over it. */
    private Target selectedTarget() {
        Object o = targetCombo == null ? null : targetCombo.getSelectedItem();
        return o instanceof Target && ((Target) o).label.equals(typedAddress()) ? (Target) o : null;
    }

    /** Plan, facts and the Start button follow the current selection and settings. */
    private void renderStartState() {
        if (planBox == null) return;
        Facts facts;
        try {
            facts = host.facts();
        } catch (RuntimeException e) {
            facts = null;
        }
        if (facts == null) facts = new Facts(0, 0, null, false);
        renderTargetHint();

        // plan — exactly what the task will run under these options
        TaskOptions o = new TaskOptions(false, facts.aiUsable(), facts.heuristic, facts.aiUnreachable());
        planBox.removeAll();
        int n = 1;
        for (TaskStep step : TaskPlan.stepsFor(o)) {
            String skipKey = TaskPlan.skipReason(step, o);
            PlainLabel name = new PlainLabel(n++ + ".  " + I18n.t(step.labelKey()));
            JPanel row = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 2));
            row.setOpaque(false);
            row.add(name);
            name.setPreferredSize(new Dimension(190, name.getPreferredSize().height));
            PlainLabel what = new PlainLabel(I18n.t(skipKey != null ? skipKey + ".plan" : step.labelKey() + ".desc"));
            what.setFont(sized(-1f, Font.PLAIN));
            what.setForeground(skipKey != null ? ColorScheme.WARNING_ORANGE : ColorScheme.TEXT_SECONDARY);
            if (skipKey != null) name.setForeground(ColorScheme.TEXT_DISABLED);
            row.add(what);
            planBox.add(left(row));
        }

        // facts
        factsBox.removeAll();
        int identities = facts.loginProfiles + facts.savedSessions;
        String idText;
        if (identities == 0) idText = I18n.t("task.ui.facts.noIdentity");
        else if (identities == 1) idText = I18n.t("task.ui.facts.oneIdentity");
        else idText = I18n.t("task.ui.facts.identities", facts.loginProfiles, facts.savedSessions);
        // Never a warning: with no saved account the task still collects sessions from Proxy history.
        factsBox.add(left(factRow(idText, false, I18n.t("task.ui.link.identities"), host::openIdentities)));
        String aiText;
        if (facts.aiLabel != null) aiText = I18n.t("task.ui.facts.ai", facts.aiLabel);
        else if (facts.aiMissing.isEmpty()) aiText = I18n.t("task.ui.facts.noAi");
        else aiText = I18n.t("task.ui.facts.aiMissing", missingText(facts.aiMissing));
        factsBox.add(left(factRow(aiText, facts.aiLabel == null, I18n.t("task.ui.link.settings"), host::openSettings)));
        // Whether the configured model answers: its own row, its own link — only on a user's click or at Start.
        if (facts.aiLabel != null && facts.aiCheckable) {
            String state;
            boolean warn = false;
            if (aiChecking) state = I18n.t("task.ui.ai.checking");
            else if (facts.aiProbe == null) state = I18n.t("task.ui.ai.untested");
            else if (facts.aiProbe.reachable()) state = I18n.t("task.ui.ai.reachable", facts.aiProbe.latencyMs);
            else {
                state = I18n.t("task.ui.ai.unreachable", I18n.t(facts.aiProbe.category.i18nKey()));
                warn = true;
            }
            JComponent row = factRow(state, warn, I18n.t("task.ui.link.testAi"), () -> runAiCheck(true, null));
            for (Component c : row.getComponents()) {
                if (c instanceof JButton) c.setEnabled(!aiChecking);
            }
            factsBox.add(left(row));
        }

        startBtnFollows();
        planBox.revalidate();
        factsBox.revalidate();
        repaint();
    }

    /** "key, model" in the screen's language. */
    private static String missingText(java.util.Set<AiReadiness.Piece> missing) {
        StringBuilder sb = new StringBuilder();
        for (AiReadiness.Piece piece : missing) {
            if (sb.length() > 0) sb.append(", ");
            sb.append(I18n.t(piece.i18nKey()));
        }
        return sb.toString();
    }

    private Facts currentFacts() {
        Facts facts;
        try {
            facts = host.facts();
        } catch (RuntimeException e) {
            facts = null;
        }
        return facts == null ? new Facts(0, 0, null, false) : facts;
    }

    /**
     * Check the AI connection on a background thread, then show the result in its row. While it runs Start and
     * the target choice wait. {@code then} (EDT) runs afterwards — Start passes the rest of the start there.
     */
    private void runAiCheck(final boolean force, final Runnable then) {
        if (aiChecking) return;
        aiChecking = true;
        setStartInputsEnabled(false);
        renderStartState();
        Thread t = new Thread(() -> {
            try {
                host.checkAi(force);
            } catch (RuntimeException e) {
                ScanLogger.get().log("ai", "AI connection check failed: " + oneLine(e.getClass().getSimpleName()));
            } finally {
                SwingUtilities.invokeLater(() -> {
                    aiChecking = false;
                    setStartInputsEnabled(true);
                    renderStartState();
                    if (then != null) then.run();
                });
            }
        }, "task-ai-check");
        t.setDaemon(true);
        t.start();
    }

    private void setStartInputsEnabled(boolean on) {
        if (targetCombo != null) targetCombo.setEnabled(on);
        if (refreshBtn != null) refreshBtn.setEnabled(on);
        if (readOnlyRadio != null) readOnlyRadio.setEnabled(on);
        if (testEnvRadio != null) testEnvRadio.setEnabled(on);
        if (startBtn != null) startBtn.setEnabled(on && !typedAddress().isEmpty());
    }

    private JComponent factRow(String text, boolean warn, String linkText, Runnable link) {
        PlainLabel l = new PlainLabel(text);
        l.setFont(sized(-1f, Font.PLAIN));
        l.setForeground(warn ? ColorScheme.WARNING_ORANGE : ColorScheme.TEXT_SECONDARY);
        JButton b = new JButton(linkText);
        b.setFont(sized(-1f, Font.PLAIN));
        b.setForeground(ColorScheme.PRIMARY_BLUE);
        b.setBorder(new EmptyBorder(0, 10, 0, 0));
        b.setContentAreaFilled(false);
        b.setFocusPainted(false);
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        b.addActionListener(e -> link.run());
        // One line, always: when the sentence is too long for the card it is the sentence that gives way
        // (cut with "…", full text in the tooltip) — the link must never be pushed out of the row.
        l.setToolTipText(text);
        l.setMinimumSize(new Dimension(0, l.getPreferredSize().height));
        b.setMinimumSize(b.getPreferredSize());
        JPanel row = new JPanel();
        row.setLayout(new BoxLayout(row, BoxLayout.X_AXIS));
        row.setBorder(new EmptyBorder(3, 0, 3, 0));
        row.setOpaque(false);
        row.add(l);
        row.add(b);
        row.add(Box.createHorizontalGlue());
        return row;
    }

    private void startClicked() {
        if (board.phase() == TaskBoard.Phase.RUNNING || aiChecking) return;
        // What the field says is what the user means to scan, not whatever was selected before.
        if (!takeTyped()) return;
        final Target target = selectedTarget();
        if (target == null || target.seed == null) return;
        final boolean testEnv = testEnvRadio.isSelected();
        Facts facts = currentFacts();
        if (facts.aiCheckable && facts.aiLabel != null && facts.aiProbe == null) {
            // One check before the plan is fixed, so the plan does not promise a model that will not answer.
            runAiCheck(false, () -> startPrepared(target, testEnv));
            return;
        }
        startPrepared(target, testEnv);
    }

    private void startPrepared(Target target, boolean testEnv) {
        if (board.phase() != TaskBoard.Phase.IDLE) return;
        ScanTask prepared;
        try {
            prepared = host.prepare(target, testEnv, new LoggingListener());
        } catch (RuntimeException e) {
            prepared = null;
        }
        if (prepared == null) return; // declined a confirmation: stay on the card, nothing was sent
        task = prepared;
        stopRequested = false;
        logTag = "task " + oneLine(target.label);
        ScanLogger.get().banner(logTag, "TASK START: " + oneLine(target.label)
                + (testEnv ? " (test environment)" : " (read-only)"));
        board.begin(target.label, testEnv);   // before start(): the worker's first report must find the board running
        prepared.start();
    }

    private void stopClicked() {
        ScanTask t = task;
        if (t == null) return;
        stopRequested = true;
        t.stop();
        render();
    }

    /** A message as one log line: line breaks in it cannot start a line of their own in the log file. */
    static String oneLine(String s) {
        if (s == null) return "";
        return s.replace('\r', ' ').replace('\n', ' ');
    }

    /** The board, plus a copy of every line in the scan log file (as the old run view kept). */
    private final class LoggingListener implements TaskListener {
        @Override public void onTaskStarted(List<TaskStep> plan) { board.onTaskStarted(plan); }

        @Override public void onStepStarted(TaskStep step) {
            ScanLogger.get().log(logTag, "▶ " + step);
            board.onStepStarted(step);
        }

        @Override public void onStepProgress(TaskStep step, String message) {
            ScanLogger.get().log(logTag, oneLine(message));
            board.onStepProgress(step, message);
        }

        @Override public void onStepStatus(TaskStep step, String status) { board.onStepStatus(step, status); }

        @Override public void onStepFinished(TaskStep step, burp.task.StepOutcome outcome) {
            if (outcome != null) {
                ScanLogger.get().log(logTag, "■ " + step + " " + outcome.status + " — " + oneLine(outcome.summary));
            }
            board.onStepFinished(step, outcome);
        }

        @Override public void onTaskFinished(burp.task.TaskSummary summary) {
            if (summary != null) {
                ScanLogger.get().log(logTag, "TASK END" + (summary.stopped ? " (stopped)" : "")
                        + ": confirmed=" + summary.confirmedCount() + " review=" + summary.needsReviewCount());
            }
            board.onTaskFinished(summary);
        }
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

    /** Draw the board. EDT only. */
    private void render() {
        TaskBoard.Phase phase = board.phase();
        drawnPhase = phase;
        if (phase == TaskBoard.Phase.IDLE) {
            clock.stop();
            cards.show(deck, CARD_START);
            return;
        }
        cards.show(deck, CARD_RUN);
        boolean running = phase == TaskBoard.Phase.RUNNING;
        if (running && !clock.isRunning()) clock.start();
        if (!running) clock.stop();

        targetLabel.setText(board.target());
        if (board.testEnv()) {
            modeChip.set(I18n.t("task.ui.mode.testenv"), ColorScheme.STATE_RUNNING_BG, ColorScheme.STATE_RUNNING_FG);
        } else {
            modeChip.set(I18n.t("task.ui.mode.readonly"), ColorScheme.STATE_DONE_BG, ColorScheme.STATE_DONE_FG);
        }
        stopBtn.setVisible(running);
        stopBtn.setEnabled(running && !stopRequested);
        stopBtn.setText(I18n.t(stopRequested ? "task.ui.stopping" : "task.ui.stop"));
        newBtn.setVisible(!running);

        List<TaskBoard.Row> rows = board.rows();
        List<Finding> confirmed = board.confirmed();
        List<Finding> review = board.review();

        stateLabel.setText(stateText(phase, rows, confirmed.size(), review.size()));
        renderClock();
        int done = 0;
        for (TaskBoard.Row r : rows) {
            if (r.state != TaskBoard.RowState.PENDING && r.state != TaskBoard.RowState.RUNNING) done++;
        }
        progress.setMaximum(Math.max(1, rows.size()));
        progress.setValue(running ? done : Math.max(1, rows.size()));
        progress.setForeground(running ? ColorScheme.PRIMARY_BLUE
                : (board.wasStopped() ? ColorScheme.TEXT_DISABLED : ColorScheme.SUCCESS_GREEN));

        renderSteps(rows);
        renderNow(phase);
        renderFindings(phase, rows, confirmed, review);
    }

    private String stateText(TaskBoard.Phase phase, List<TaskBoard.Row> rows, int confirmed, int review) {
        if (phase == TaskBoard.Phase.RUNNING) {
            TaskStep cur = board.currentStep();
            if (rows.isEmpty()) return I18n.t("task.ui.state.starting");
            if (cur == null) return I18n.t("task.ui.state.between", board.stepPosition(), rows.size());
            return I18n.t("task.ui.state.step", board.stepPosition(), rows.size(), I18n.t(cur.labelKey()));
        }
        int failed = 0, skipped = 0, notRun = 0;
        for (TaskBoard.Row r : rows) {
            if (r.state == TaskBoard.RowState.FAILED) failed++;
            else if (r.state == TaskBoard.RowState.SKIPPED) skipped++;
            else if (r.state == TaskBoard.RowState.NOT_RUN) notRun++;
        }
        StringBuilder sb = new StringBuilder(I18n.t(board.wasStopped() ? "task.ui.state.stopped" : "task.ui.state.done"));
        sb.append(" · ").append(confirmed + review == 0 ? I18n.t("task.sum.none")
                : I18n.t("task.sum.findings", confirmed, review));
        // What did not run is said as plainly as what did.
        if (failed > 0) sb.append(" · ").append(I18n.t("task.ui.state.failed", failed));
        if (skipped > 0) sb.append(" · ").append(I18n.t("task.ui.state.skipped", skipped));
        if (notRun > 0) sb.append(" · ").append(I18n.t("task.ui.state.notRun", notRun));
        return sb.toString();
    }

    private void renderClock() {
        if (clockLabel == null) return;
        long s = board.elapsedMs() / 1000;
        clockLabel.setText(s >= 3600
                ? String.format(Locale.ROOT, "%d:%02d:%02d", s / 3600, (s % 3600) / 60, s % 60)
                : String.format(Locale.ROOT, "%02d:%02d", s / 60, s % 60));
    }

    private void renderSteps(List<TaskBoard.Row> rows) {
        if (stepRows.size() != rows.size()) {
            stepsBox.removeAll();
            stepRows.clear();
            for (int i = 0; i < rows.size(); i++) {
                StepRow r = new StepRow(i + 1);
                stepRows.add(r);
                stepsBox.add(r);
            }
        }
        for (int i = 0; i < rows.size(); i++) stepRows.get(i).update(rows.get(i));
        stepsBox.revalidate();
        stepsBox.repaint();
    }

    private void renderNow(TaskBoard.Phase phase) {
        String now = board.nowLine();
        if (phase == TaskBoard.Phase.FINISHED) {
            now = I18n.t(board.wasStopped() ? "task.ui.now.stopped" : "task.ui.now.finished");
        } else if (now.isEmpty()) {
            now = I18n.t("task.ui.now.waiting");
        }
        if (!now.equals(nowArea.getText())) nowArea.setText(now);
        nowTitle.setText(upper(I18n.t(phase == TaskBoard.Phase.FINISHED ? "task.ui.result" : "task.ui.now")));

        long seen = board.linesSeen();
        if (seen != renderedLines) {
            renderedLines = seen;
            StringBuilder sb = new StringBuilder();
            for (String line : board.recentLines(TaskBoard.MAX_LOG_LINES)) {
                if (sb.length() > 0) sb.append('\n');
                sb.append(line);
            }
            logArea.setText(sb.toString());
            logArea.setCaretPosition(logArea.getDocument().getLength()); // keep the newest line in view
        }
    }

    private void renderFindings(TaskBoard.Phase phase, List<TaskBoard.Row> rows,
                                List<Finding> confirmed, List<Finding> review) {
        confirmedChip.setText(I18n.t("task.ui.findings.confirmed", confirmed.size()));
        confirmedChip.setForeground(confirmed.isEmpty() ? ColorScheme.TEXT_DISABLED : ColorScheme.ERROR_RED);
        reviewChip.setText(I18n.t("task.ui.findings.review", review.size()));
        reviewChip.setForeground(review.isEmpty() ? ColorScheme.TEXT_DISABLED : ColorScheme.WARNING_ORANGE);

        int total = confirmed.size() + review.size();
        List<Shown> want = new ArrayList<>(total);
        for (Finding f : confirmed) want.add(new Shown(f, false));
        for (Finding f : review) want.add(new Shown(f, true));
        boolean same = findingsModel.getSize() == total;
        for (int i = 0; same && i < total; i++) {
            Shown have = findingsModel.get(i);
            same = have.finding == want.get(i).finding && have.review == want.get(i).review;
        }
        if (!same) {
            // Refilled while the user reads a finding: it stays selected as long as it is still on the shelf.
            Finding keep = selectedFinding();
            refilling = true;
            try {
                findingsModel.clear();
                int at = -1;
                for (Shown sh : want) {
                    if (sh.finding == keep) at = findingsModel.getSize();
                    findingsModel.addElement(sh);
                }
                if (at >= 0) findingsList.setSelectedIndex(at);
                else findingsList.clearSelection();
            } finally {
                refilling = false;
            }
        }
        showDetail(selectedFinding());
        fitShelfList();
        boolean any = total > 0;
        findingsScroll.setVisible(any);
        noFindings.setVisible(!any);
        if (!any) {
            String key;
            if (phase == TaskBoard.Phase.RUNNING) {
                key = "task.ui.findings.none.running";
            } else {
                boolean incomplete = board.wasStopped();
                for (TaskBoard.Row r : rows) {
                    if (r.state != TaskBoard.RowState.DONE) incomplete = true;
                }
                // "Nothing found" is only said when every step actually ran to its end.
                key = incomplete ? "task.ui.findings.none.partial" : "task.ui.findings.none.done";
            }
            noFindings.setText(I18n.t(key));
        }
    }

    // ================================================================== finding detail

    private Finding selectedFinding() {
        Shown sh = findingsList == null ? null : findingsList.getSelectedValue();
        return sh == null ? null : sh.finding;
    }

    /** Fill the detail for {@code f}, or hide it when nothing is selected. EDT only. */
    private void showDetail(Finding f) {
        if (detailBox == null) return;
        if (f == null) {
            shownFinding = null;
            if (detailBox.isVisible()) {
                detailBox.setVisible(false);
                fitShelfList();
                detailBox.revalidate();
            }
            return;
        }
        if (f == shownFinding && detailBox.isVisible()) return;
        shownFinding = f;
        actionStatus.setText(" ");

        String url = f.getAffectedUrl() == null ? "" : f.getAffectedUrl().trim();
        String title = severityText(f.getEffectiveSeverity()) + "  ·  " + (f.getType() == null ? "" : f.getType())
                + (url.isEmpty() ? "" : "  ·  " + url);
        detailTitle.setText(title);
        detailTitle.setToolTipText(title);

        String why = whyOf(f);
        detailWhy.setText(why.isEmpty() ? "" : I18n.t("task.ui.ev.why") + ": " + why);
        detailWhy.setVisible(!why.isEmpty());

        detailEvidence.removeAll();
        List<Pane> panes = triple(f);
        String evidence = bounded(Redactor.redactHttp(nz(f.getEvidence()).trim()), EVIDENCE_CHARS);
        if (!panes.isEmpty()) {
            JPanel grid = new JPanel(new GridLayout(1, panes.size(), 14, 0));
            grid.setOpaque(false);
            for (Pane pane : panes) grid.add(paneView(pane));
            detailEvidence.add(grid, BorderLayout.CENTER);
        }
        if (!evidence.isEmpty()) {
            JPanel ev = new JPanel(new BorderLayout(0, 3));
            ev.setOpaque(false);
            ev.add(sectionLabel(I18n.t("task.ui.ev.evidence")), BorderLayout.NORTH);
            ev.add(boxedText(evidence, panes.isEmpty() ? 5 : 2), BorderLayout.CENTER);
            detailEvidence.add(ev, panes.isEmpty() ? BorderLayout.CENTER : BorderLayout.SOUTH);
        }
        if (panes.isEmpty() && evidence.isEmpty()) {
            PlainLabel none = new PlainLabel(I18n.t("task.ui.ev.none"));
            none.setForeground(ColorScheme.TEXT_SECONDARY);
            detailEvidence.add(none, BorderLayout.CENTER);
        }

        boolean bundle = f.hasReproBundle();
        curlBtn.setEnabled(bundle);
        curlBtn.setToolTipText(bundle ? null : I18n.t("task.ui.act.curl.none"));

        detailBox.setVisible(true);
        fitShelfList();
        detailBox.revalidate();
        detailBox.repaint();
    }

    /** While a detail is open the list takes no more room than its rows need, so the steps keep theirs. */
    private void fitShelfList() {
        int full = 150;
        int h = detailBox.isVisible()
                ? Math.min(full, Math.max(1, findingsModel.getSize()) * findingsList.getFixedCellHeight() + 4)
                : full;
        if (findingsScroll.getPreferredSize().height != h) {
            findingsScroll.setPreferredSize(new Dimension(100, h));
            findingsScroll.revalidate();
        }
    }

    private JComponent paneView(Pane pane) {
        JPanel col = new Column(0);
        col.add(left(sectionLabel(pane.title)));
        if (!pane.sub.isEmpty()) {
            PlainLabel sub = new PlainLabel(pane.sub);
            sub.setFont(sized(-2f, Font.PLAIN));
            sub.setForeground(ColorScheme.TEXT_SECONDARY);
            sub.setToolTipText(pane.sub);
            col.add(left(sub));
        }
        PlainLabel status = new PlainLabel(pane.status.isEmpty() ? " " : pane.status);
        status.setFont(sized(0f, Font.BOLD));
        status.setForeground(ColorScheme.TEXT_PRIMARY);
        status.setBorder(new EmptyBorder(3, 0, 3, 0));
        col.add(left(status));
        JPanel p = new JPanel(new BorderLayout());
        p.setOpaque(false);
        p.add(col, BorderLayout.NORTH);
        p.add(boxedText(pane.body, 5), BorderLayout.CENTER);
        return p;
    }

    /** Literal text in a small bordered, scrolling box of {@code rows} lines. */
    private JComponent boxedText(String text, int rows) {
        JTextArea a = plainArea();
        a.setFont(sized(-1f, Font.PLAIN));
        a.setForeground(ColorScheme.TEXT_PRIMARY);
        a.setRows(rows);
        a.setColumns(20);
        a.setText(text);
        a.setCaretPosition(0);
        a.setBorder(new EmptyBorder(4, 6, 4, 6));
        JScrollPane sp = new JScrollPane(a,
                ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED, ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        sp.setBorder(BorderFactory.createLineBorder(ColorScheme.BORDER_LIGHT));
        sp.setOpaque(false);
        sp.getViewport().setOpaque(false);
        sp.getVerticalScrollBar().setUnitIncrement(16);
        return sp;
    }

    private void sendShownToRepeater() {
        Finding f = shownFinding;
        if (f == null) return;
        int sent = host.sendToRepeater(f);
        actionStatus.setText(sent > 0 ? I18n.t("task.ui.act.sent", sent) : I18n.t("task.ui.act.nothingToSend"));
    }

    private void copyShownAsCurl() {
        Finding f = shownFinding;
        if (f == null || !f.hasReproBundle()) return;
        host.copyToClipboard(ReproExporter.toCurl(f.getReproSteps()));
        actionStatus.setText(I18n.t("task.ui.act.copied.curl"));
    }

    private void copyShownNote() {
        Finding f = shownFinding;
        if (f == null) return;
        host.copyToClipboard(PoCGenerator.buildReproductionNote(f, null));
        actionStatus.setText(I18n.t("task.ui.act.copied.note"));
    }

    private void markShownFalsePositive() {
        Finding f = shownFinding;
        if (f == null) return;
        if (!host.markFalsePositive(f)) return; // the user declined: nothing changes
        board.dismiss(f);
        render();
    }

    /** Most characters of one evidence column / of the evidence text shown here (all of it is in the exports). */
    private static final int PANE_CHARS = 1500;
    private static final int EVIDENCE_CHARS = 4000;
    private static final int WHY_CHARS = 400;

    /** One column of the evidence: who asked, what came back. All plain text. */
    static final class Pane {
        final String title;
        final String sub;
        final String status;
        final String body;

        Pane(String title, String sub, String status, String body) {
            this.title = title;
            this.sub = sub == null ? "" : sub;
            this.status = status == null ? "" : status;
            this.body = body == null ? "" : body;
        }
    }

    /**
     * The owner / other account / control comparison, from the reproduction bundle when the finding has one,
     * else from the responses it recorded. Empty when it has neither (the evidence text stands alone then).
     */
    static List<Pane> triple(Finding f) {
        List<Pane> out = new ArrayList<>();
        List<ReproStep> steps = f.getReproSteps();
        if (steps != null && !steps.isEmpty()) {
            ReproStep owner = firstOf(steps, ReproStep.Role.VICTIM);
            if (owner == null) owner = firstOf(steps, ReproStep.Role.OWN);
            ReproStep other = firstOf(steps, ReproStep.Role.ATTACK);
            ReproStep control = firstOf(steps, ReproStep.Role.PUBLIC);
            if (control == null) control = firstOf(steps, ReproStep.Role.CONTROL);
            addStep(out, "task.ui.ev.owner", owner);
            addStep(out, "task.ui.ev.other", other);
            addStep(out, "task.ui.ev.control", control);
            if (!out.isEmpty()) return out;
        }
        String owner = nz(f.getBaselineResponse()), other = nz(f.getHttpResponse()), control = nz(f.getControlResponse());
        int present = (owner.isEmpty() ? 0 : 1) + (other.isEmpty() ? 0 : 1) + (control.isEmpty() ? 0 : 1);
        if (present < 2) return out; // one answer alone is no comparison
        addRaw(out, "task.ui.ev.owner", owner);
        addRaw(out, "task.ui.ev.other", other);
        addRaw(out, "task.ui.ev.control", control);
        return out;
    }

    private static ReproStep firstOf(List<ReproStep> steps, ReproStep.Role role) {
        for (ReproStep s : steps) if (s != null && s.getRole() == role) return s;
        return null;
    }

    private static void addStep(List<Pane> out, String titleKey, ReproStep s) {
        if (s == null) return;
        String sub = ReproExporter.roleLabel(s.getRole()) + (s.getDetail().isEmpty() ? "" : "  ·  " + s.getDetail());
        String[] sb = statusAndBody(s.responseText());
        out.add(new Pane(I18n.t(titleKey), sub, sb[0], sb[1]));
    }

    private static void addRaw(List<Pane> out, String titleKey, String raw) {
        if (raw.isEmpty()) return;
        String[] sb = statusAndBody(raw);
        out.add(new Pane(I18n.t(titleKey), "", sb[0], sb[1]));
    }

    /**
     * {status line, body} of a recorded answer. A full response is split at its blank line (headers, which can
     * carry Set-Cookie, are left out); anything else is all body. Credentials are masked and the body bounded.
     */
    static String[] statusAndBody(String raw) {
        if (raw == null || raw.isEmpty()) return new String[]{"", I18n.t("task.ui.ev.noResponse")};
        String status = "";
        String body = raw;
        if (raw.startsWith("HTTP/")) {
            int eol = raw.indexOf('\n');
            status = (eol < 0 ? raw : raw.substring(0, eol)).trim();
            int blank = raw.indexOf("\r\n\r\n");
            int skip = 4;
            if (blank < 0) { blank = raw.indexOf("\n\n"); skip = 2; }
            body = blank < 0 ? "" : raw.substring(blank + skip);
        }
        body = Redactor.redactHttp(body).trim();
        if (body.isEmpty()) body = I18n.t("task.ui.ev.emptyBody");
        return new String[]{status, bounded(body, PANE_CHARS)};
    }

    /** What the verifier wrote down about how the finding was checked; the description when it wrote nothing. */
    static String whyOf(Finding f) {
        StringBuilder sb = new StringBuilder();
        List<String> steps = f.getVerificationSteps();
        if (steps != null) {
            for (String s : steps) {
                if (s == null || s.trim().isEmpty()) continue;
                if (sb.length() > 0) sb.append('\n');
                sb.append(s.trim());
            }
        }
        if (sb.length() == 0) sb.append(nz(f.getDescription()).trim());
        return bounded(sb.toString(), WHY_CHARS);
    }

    private static String bounded(String s, int max) {
        if (s == null) return "";
        if (s.length() <= max) return s;
        return s.substring(0, max) + "\n" + I18n.t("task.ui.ev.more", s.length() - max);
    }

    private static String nz(String s) { return s == null ? "" : s; }

    // ================================================================== small components

    /** A label that shows its text literally: Swing's HTML rendering is switched off for it and its tooltip. */
    static class PlainLabel extends JLabel {
        PlainLabel() { this(""); }

        PlainLabel(String text) {
            super();
            putClientProperty("html.disable", Boolean.TRUE);
            setText(text);
        }

        @Override public JToolTip createToolTip() {
            JToolTip tip = super.createToolTip();
            tip.putClientProperty("html.disable", Boolean.TRUE);
            return tip;
        }
    }

    /** A small rounded tag. */
    private static final class Chip extends PlainLabel {
        private Color fill = new Color(0, 0, 0, 0);

        Chip() {
            setBorder(new EmptyBorder(2, 10, 2, 10));
            setOpaque(false);
        }

        void set(String text, Color bg, Color fg) {
            setText(text);
            fill = bg;
            setForeground(fg);
            repaint();
        }

        @Override protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(fill);
            g2.fillRoundRect(0, 0, getWidth(), getHeight(), getHeight(), getHeight());
            g2.dispose();
            super.paintComponent(g);
        }
    }

    /** The state mark of a step row — drawn, so it never depends on a font having the glyph. */
    private static final class StateIcon implements Icon {
        private static final int S = 18;
        private final TaskBoard.RowState state;

        StateIcon(TaskBoard.RowState state) { this.state = state; }

        @Override public int getIconWidth() { return S; }

        @Override public int getIconHeight() { return S; }

        @Override public void paintIcon(Component c, Graphics g, int x, int y) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
            g2.translate(x, y);
            Color quiet = ColorScheme.TEXT_DISABLED;
            switch (state) {
                case DONE:
                    g2.setColor(ColorScheme.SUCCESS_GREEN);
                    g2.fillOval(0, 0, S, S);
                    g2.setColor(Color.WHITE);
                    g2.setStroke(new BasicStroke(2f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                    g2.drawPolyline(new int[]{5, 8, 13}, new int[]{9, 12, 6}, 3);
                    break;
                case RUNNING:
                    g2.setColor(ColorScheme.PRIMARY_BLUE);
                    g2.fillOval(0, 0, S, S);
                    g2.setColor(Color.WHITE);
                    g2.fillOval(6, 6, 6, 6);
                    break;
                case FAILED:
                    g2.setColor(ColorScheme.ERROR_RED);
                    g2.fillOval(0, 0, S, S);
                    g2.setColor(Color.WHITE);
                    g2.setStroke(new BasicStroke(2f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                    g2.drawLine(6, 6, 12, 12);
                    g2.drawLine(12, 6, 6, 12);
                    break;
                case STOPPED:
                    g2.setColor(quiet);
                    g2.fillOval(0, 0, S, S);
                    g2.setColor(Color.WHITE);
                    g2.fillRect(6, 6, 6, 6);
                    break;
                case SKIPPED:
                    g2.setColor(quiet);
                    g2.setStroke(new BasicStroke(1.5f));
                    g2.drawOval(1, 1, S - 2, S - 2);
                    g2.setStroke(new BasicStroke(2f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                    g2.drawLine(6, 9, 12, 9);
                    break;
                default: // PENDING, NOT_RUN
                    g2.setColor(quiet);
                    g2.setStroke(new BasicStroke(1.5f));
                    g2.drawOval(1, 1, S - 2, S - 2);
                    break;
            }
            g2.dispose();
        }
    }

    /** One step: mark, name, how long it took, and one or two lines on how it went. */
    private final class StepRow extends JPanel {
        private final JLabel mark = new JLabel();
        private final PlainLabel name = new PlainLabel();
        private final PlainLabel side = new PlainLabel();
        private final WrapText summary = new WrapText(STEPS_WIDTH - 18 - 12 - 30);
        private final int number;
        private TaskBoard.RowState shown;

        StepRow(int number) {
            this.number = number;
            setLayout(new BorderLayout(12, 0));
            setOpaque(false);
            setBorder(new EmptyBorder(10, 4, 10, 14));
            setAlignmentX(Component.LEFT_ALIGNMENT);
            mark.setVerticalAlignment(SwingConstants.TOP);
            mark.setBorder(new EmptyBorder(1, 0, 0, 0));
            add(mark, BorderLayout.WEST);

            side.setFont(sized(-1f, Font.PLAIN));
            side.setForeground(ColorScheme.TEXT_SECONDARY);
            JPanel top = new JPanel(new BorderLayout(8, 0));
            top.setOpaque(false);
            top.add(name, BorderLayout.CENTER);
            top.add(side, BorderLayout.EAST);

            summary.setFont(sized(-1f, Font.PLAIN));
            summary.setBorder(new EmptyBorder(3, 0, 0, 0));
            JPanel text = new JPanel(new BorderLayout());
            text.setOpaque(false);
            text.add(top, BorderLayout.NORTH);
            text.add(summary, BorderLayout.CENTER);
            add(text, BorderLayout.CENTER);
        }

        void update(TaskBoard.Row r) {
            if (shown != r.state) {
                shown = r.state;
                mark.setIcon(new StateIcon(r.state));
            }
            boolean running = r.state == TaskBoard.RowState.RUNNING;
            boolean quiet = r.state == TaskBoard.RowState.PENDING || r.state == TaskBoard.RowState.NOT_RUN
                    || r.state == TaskBoard.RowState.SKIPPED;
            name.setText(number + ".  " + I18n.t(r.step.labelKey()));
            name.setFont(sized(1f, running ? Font.BOLD : Font.PLAIN));
            name.setForeground(quiet ? ColorScheme.TEXT_SECONDARY : ColorScheme.TEXT_PRIMARY);

            String line;
            Color lineColor = ColorScheme.TEXT_SECONDARY;
            switch (r.state) {
                case PENDING: line = I18n.t("task.ui.row.pending"); break;
                case RUNNING: line = r.status.isEmpty() ? I18n.t("task.ui.row.running") : r.status; break;
                case NOT_RUN: line = I18n.t("task.ui.row.notRun"); break;
                case FAILED:  line = r.summary; lineColor = ColorScheme.ERROR_RED; break;
                case SKIPPED: line = r.summary; lineColor = ColorScheme.WARNING_ORANGE; break;
                default:      line = r.summary; break;
            }
            summary.setForeground(lineColor);
            if (!line.equals(summary.getText())) summary.setText(line);
            side.setText(r.durationMs >= 1000 ? duration(r.durationMs) : "");
            setMaximumSize(new Dimension(Integer.MAX_VALUE, getPreferredSize().height));
        }
    }

    private static String duration(long ms) {
        long s = ms / 1000;
        if (s < 60) return I18n.t("task.ui.dur.s", s);
        return I18n.t("task.ui.dur.ms", s / 60, s % 60);
    }

    /** Plain wrapping text whose height is worked out for a known column width. */
    private static final class WrapText extends JTextArea {
        private final int width;

        WrapText(int width) {
            this.width = width;
            setEditable(false);
            setLineWrap(true);
            setWrapStyleWord(true);
            setOpaque(false);
            setFocusable(false);
        }

        @Override public Dimension getPreferredSize() {
            javax.swing.text.View v = getUI().getRootView(this);
            Insets in = getInsets();
            v.setSize(width, Float.MAX_VALUE);
            int h = (int) Math.ceil(v.getPreferredSpan(javax.swing.text.View.Y_AXIS));
            return new Dimension(width + in.left + in.right, h + in.top + in.bottom);
        }
    }

    /** A finding in the shelf, with the bucket it is shown in. */
    private static final class Shown {
        final Finding finding;
        final boolean review;

        Shown(Finding finding, boolean review) {
            this.finding = finding;
            this.review = review;
        }
    }

    private final class FindingRenderer extends JPanel implements ListCellRenderer<Shown> {
        private final PlainLabel severity = new PlainLabel();
        private final PlainLabel title = new PlainLabel();
        private final PlainLabel where = new PlainLabel();
        private final PlainLabel tag = new PlainLabel();
        private final JPanel mid;
        private Color bar = Color.GRAY;

        FindingRenderer() {
            setLayout(new BorderLayout(12, 0));
            setBorder(new EmptyBorder(0, 14, 0, 12));
            severity.setFont(sized(-1f, Font.BOLD));
            severity.setPreferredSize(new Dimension(64, 20));
            title.setFont(sized(0f, Font.BOLD));
            where.setFont(sized(-1f, Font.PLAIN));
            tag.setFont(sized(-1f, Font.BOLD));
            JPanel mid = new JPanel(new BorderLayout(12, 0));
            mid.setOpaque(false);
            mid.add(title, BorderLayout.WEST);
            mid.add(where, BorderLayout.CENTER);
            add(severity, BorderLayout.WEST);
            add(mid, BorderLayout.CENTER);
            add(tag, BorderLayout.EAST);
            this.mid = mid;
        }

        /** A cell renderer is sized, painted and forgotten; it lays itself out the moment it is sized. */
        @Override public void setBounds(int x, int y, int w, int h) {
            super.setBounds(x, y, w, h);
            doLayout();
            mid.doLayout();
        }

        @Override public Component getListCellRendererComponent(JList<? extends Shown> list, Shown value,
                                                                int index, boolean selected, boolean focus) {
            Finding f = value.finding;
            String sev = f.getEffectiveSeverity();
            bar = ColorScheme.getSeverityColor(sev);
            severity.setText(severityText(sev));
            severity.setForeground(bar);
            title.setText(f.getType() == null ? "" : f.getType());
            where.setText(pathOf(f.getAffectedUrl()));
            tag.setText(I18n.t(value.review ? "task.ui.findings.tag.review" : "task.ui.findings.tag.confirmed"));
            tag.setForeground(value.review ? ColorScheme.WARNING_ORANGE : ColorScheme.SUCCESS_GREEN);
            setBackground(selected ? ColorScheme.TABLE_SELECTION_BG
                    : (index % 2 == 0 ? ColorScheme.TABLE_BG : ColorScheme.TABLE_BG_ALT));
            Color ink = selected ? ColorScheme.TABLE_SELECTION_FG : ColorScheme.TEXT_PRIMARY;
            title.setForeground(ink);
            where.setForeground(selected ? ColorScheme.TABLE_SELECTION_FG : ColorScheme.TEXT_SECONDARY);
            return this;
        }

        @Override protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            g.setColor(bar);
            g.fillRect(0, 0, 4, getHeight());
        }
    }

    private static String severityText(String sev) {
        String s = sev == null ? "" : sev.trim().toLowerCase(Locale.ROOT);
        switch (s) {
            case "critical": return I18n.t("task.ui.sev.critical");
            case "high":     return I18n.t("task.ui.sev.high");
            case "medium":   return I18n.t("task.ui.sev.medium");
            case "low":      return I18n.t("task.ui.sev.low");
            default:         return I18n.t("task.ui.sev.info");
        }
    }

    /** Path and query of a URL (the host is already in the header); the text itself when it is not a URL. */
    static String pathOf(String url) {
        if (url == null) return "";
        String u = url.trim();
        int scheme = u.indexOf("://");
        if (scheme < 0) return u;
        int slash = u.indexOf('/', scheme + 3);
        return slash < 0 ? "/" : u.substring(slash);
    }

    /** Only targets can be selected: text typed into the field is turned into one first ({@link #takeTyped}). */
    private static final class TargetModel extends DefaultComboBoxModel<Target> {
        @Override public void setSelectedItem(Object o) {
            if (o == null || o instanceof Target) super.setSelectedItem(o);
        }
    }

    /** Shows a target as its label; what the user types stays plain text. */
    private static final class TargetEditor extends javax.swing.plaf.basic.BasicComboBoxEditor {
        @Override public void setItem(Object o) {
            String text = o instanceof Target ? ((Target) o).label : "";
            if (!text.equals(editor.getText())) editor.setText(text);
        }

        @Override public Object getItem() { return editor.getText(); }
    }

    private static final class TargetRenderer extends DefaultListCellRenderer {
        @Override public Component getListCellRendererComponent(JList<?> list, Object value, int index,
                                                                boolean selected, boolean focus) {
            putClientProperty("html.disable", Boolean.TRUE);
            String text = value instanceof Target ? ((Target) value).label : "";
            return super.getListCellRendererComponent(list, text, index, selected, focus);
        }
    }
}
