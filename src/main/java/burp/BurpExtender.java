package burp;

import javax.swing.*;
import java.awt.*;
import java.io.PrintWriter;
import java.util.Map;
import java.util.HashMap;
import java.util.List;

import burp.i18n.I18n;
import burp.i18n.I18nUI;
import burp.ambient.AmbientCoordinator;
import burp.ambient.BackgroundHunter;
import burp.ambient.OpportunityQueue;
import burp.ambient.PassiveTriage;
import burp.ambient.TargetModel;

/**
 * AppSecHunter
 * Advanced Burp Suite Extension for AI-Powered Vulnerability Detection
 *
 * @author Zahid Eroglu
 * @version 2.3
 * @since 2025
 */
public class BurpExtender implements IBurpExtender, ITab, IHttpListener, 
                                      IContextMenuFactory, IScannerCheck, IExtensionStateListener {
    
    // Core components
    private IBurpExtenderCallbacks callbacks;
    private IExtensionHelpers helpers;
    private PrintWriter stdout;
    private PrintWriter stderr;
    
    // UI Components
    private JTabbedPane mainTabbedPane;
    /** The task screen — the first tab, and where a scan is started and watched. */
    private ChatPanel chatPanel;
    private TaskPanel taskPanel;
    /** Second row of tabs for what is not the task: single-request runs, the matrix grid, the copilot. */
    private JTabbedPane advancedTabs;
    private DetectionPanel detectionPanel;
    private FindingsPanel globalFindingsPanel;
    private burp.authz.AuthMatrixPanel authMatrixPanel;
    private AssistantPanel assistantPanel;
    private SettingsPanel settingsPanel;

    // Managers
    private AiApiClient aiClient;
    private DatabaseManager databaseManager;
    private ScanManager scanManager;
    private SettingsManager settingsManager;
    private FilterEngine filterEngine;
    private MultiSessionTester multiSessionTester;
    private burp.session.CredentialStore credentialStore;
    private burp.session.SessionKeeper sessionKeeper;

    // Ambient Security Copilot
    private TargetModel targetModel;
    private OpportunityQueue opportunityQueue;
    private PassiveTriage passiveTriage;
    private AmbientCoordinator ambientCoordinator;
    private BackgroundHunter backgroundHunter;

    // Extension info
    private static final String EXTENSION_NAME = "AppSecHunter";
    private static final String AUTHOR = "Zahid Eroglu";
    public static final String VERSION = "2.3";
    
    /**
     * Extension entry point
     */
    @Override
    public void registerExtenderCallbacks(IBurpExtenderCallbacks burpCallbacks) {
        // Save callbacks and helpers. Every component of this extension is handed the WRAPPED callbacks,
        // which tag exactly our own makeHttpRequest calls with the scan-marker header (see TaggingCallbacks).
        // The parameter has its own name on purpose: while it was also called "callbacks" it hid the field
        // in this method, and the background hunter built here got the unwrapped object — its requests
        // went out without the marker.
        this.callbacks = burp.scan.TaggingCallbacks.wrap(burpCallbacks,
                () -> settingsManager == null ? null : settingsManager.getSettings());
        this.helpers = callbacks.getHelpers();

        // Wire up AI usage tracking (loads persisted token totals)
        AIUsageStats.getInstance().init(callbacks);

        // Set up output streams
        this.stdout = new PrintWriter(callbacks.getStdout(), true);
        this.stderr = new PrintWriter(callbacks.getStderr(), true);
        
        // Set extension name
        callbacks.setExtensionName(EXTENSION_NAME);
        
        // Print banner
        printBanner();
        
        try {
            // Initialize managers
            stdout.println("[*] Initializing managers...");
            initializeManagers();
            
            // Create UI and register tab on EDT
            stdout.println("[*] Creating user interface...");
            Runnable uiInit = () -> {
                try {
                    createUI();
                    stdout.println("[✓] UI initialized successfully");

                    callbacks.addSuiteTab(BurpExtender.this);
                    stdout.println("[✓] Suite tab registered");
                } catch (Exception e) {
                    stderr.println("[✗] UI initialization failed: " + e.getMessage());
                    e.printStackTrace(stderr);
                }
            };
            if (SwingUtilities.isEventDispatchThread()) {
                uiInit.run();
            } else {
                SwingUtilities.invokeAndWait(uiInit);
            }

            // Background hunter (needs the detection panel built in createUI for its live view)
            Settings liveSettings = settingsManager.getSettings();
            backgroundHunter = new BackgroundHunter(callbacks, helpers, aiClient, liveSettings, scanManager,
                    multiSessionTester, opportunityQueue, targetModel, scanManager.getGlobalRateLimiter(),
                    detectionPanel, stdout, stderr);
            if (assistantPanel != null) {
                assistantPanel.setHunter(backgroundHunter); // kill switch + budget meter
                assistantPanel.setIntrusiveConsent(this::confirmIntrusiveIfNeeded);
            }
            if (settingsPanel != null) {
                settingsPanel.setAmbientApplyHook(this::applyAmbientToggles); // apply toggles on Save
            }
            if (liveSettings.isAmbientHunterEnabled()) {
                backgroundHunter.start();
            }

            // Register extension components
            stdout.println("[*] Registering Burp Suite integration...");
            callbacks.registerHttpListener(this);
            callbacks.registerContextMenuFactory(this);
            callbacks.registerScannerCheck(this);
            callbacks.registerExtensionStateListener(this);
            
            stdout.println("[✓] " + EXTENSION_NAME + " loaded successfully!");
            stdout.println("[✓] Created by " + AUTHOR);
            stdout.println("[✓] Version " + VERSION);
            stdout.println("[📝] Tarama logları kaydediliyor: " + ScanLogger.get().currentFilePath());
            stdout.println("[i] Ready to scan!");
            
        } catch (Exception e) {
            stderr.println("[✗] Extension initialization failed: " + e.getMessage());
            e.printStackTrace(stderr);
        }
    }
    
    /**
     * Print extension banner
     */
    private void printBanner() {
        stdout.println("\n" +
            "╔══════════════════════════════════════════════════════════════╗\n" +
            "║                                                              ║\n" +
            "║                         AppSecHunter                         ║\n" +
            "║        AI-Powered Web Security Scanner for Burp Suite        ║\n" +
            "║                                                              ║\n" +
            "║    Providers: Local LLM · OpenAI · OpenRouter · and more     ║\n" +
            "║                   Created by Zahid Eroglu                    ║\n" +
            "║                    Version " + VERSION + "\n" +
            "║                                                              ║\n" +
            "╚══════════════════════════════════════════════════════════════╝\n");
    }
    
    /**
     * Initialize all managers
     */
    private void initializeManagers() throws Exception {
        // Load settings
        settingsManager = new SettingsManager(callbacks);
        Settings settings = settingsManager.loadSettings();
        
        // Initialize database
        databaseManager = new DatabaseManager();
        databaseManager.initialize();
        
        // Initialize AI API client
        aiClient = AiApiClient.createClient(settings);
        
        // Initialize filter engine
        filterEngine = new FilterEngine(callbacks, settings);
        
        // Initialize scan manager
        scanManager = new ScanManager(
            callbacks,
            helpers,
            aiClient,
            databaseManager,
            filterEngine,
            settings,
            stdout,
            stderr
        );

        // Initialize AI-powered PoC Generator
        PoCGenerator.initialize(aiClient, stdout, stderr);
        stdout.println("[✓] AI-powered PoC Generator initialized");

        multiSessionTester = new MultiSessionTester(callbacks, helpers, aiClient, stdout, stderr);
        scanManager.setMultiSessionTester(multiSessionTester); // agentic pentester reuses saved identities
        // Agent control: requests that need the tester's approval are shown in a dialog over the extension tab.
        scanManager.setAgentApprover(new AgentApprovalDialog(() -> mainTabbedPane));
        // Faz 2: encrypted login-profile store + session freshness / auto-relogin keeper.
        credentialStore = new burp.session.CredentialStore(callbacks, stderr);
        sessionKeeper = new burp.session.SessionKeeper(callbacks, helpers, multiSessionTester, credentialStore, stdout, stderr);
        scanManager.setSessionKeeper(sessionKeeper);
        stdout.println("[✓] Multi-Session Tester + SessionKeeper initialized");

        // Ambient Security Copilot: passive triage over proxy traffic (LLM-free hot path)
        targetModel = new TargetModel();
        opportunityQueue = new OpportunityQueue(targetModel);
        passiveTriage = new PassiveTriage(helpers, filterEngine, settings, targetModel,
                opportunityQueue, databaseManager, stdout, stderr);
        passiveTriage.setMinScore(settings.getAmbientMinScore());
        ambientCoordinator = new AmbientCoordinator(passiveTriage, stdout, stderr);
        if (settings.isAmbientEnabled()) {
            ambientCoordinator.start();
        }
        stdout.println("[✓] Ambient Security Copilot initialized"
                + (settings.isAmbientEnabled() ? " (active)" : " (disabled)"));

        stdout.println("[✓] Managers initialized");
    }
    
    /**
     * Create main UI
     */
    /** Tab order ↔ i18n keys, used both to caption tabs and to re-caption them on a language switch. */
    private static final String[] TAB_KEYS = { "tab.task", "tab.findings", "tab.advanced", "tab.settings" };
    private static final int TAB_FINDINGS = 1, TAB_ADVANCED = 2, TAB_SETTINGS = 3;
    /** The tabs inside "Advanced", in order. */
    private static final String[] ADVANCED_TAB_KEYS = { "tab.fullscan", "tab.runs", "tab.authmatrix", "tab.copilot" };
    private static final int ADV_MATRIX = 2, ADV_COPILOT = 3;

    private void createUI() {
        // Load the persisted UI language before building any text.
        I18n.setLang(settingsManager.getSettings().getLanguage());

        // Re-detect light/dark NOW that Burp's Look-and-Feel is active, so every panel built
        // below picks up colors matching the real theme (the static init can run too early).
        ColorScheme.refreshTheme();

        // Main tabbed pane with modern look
        mainTabbedPane = new JTabbedPane();
        mainTabbedPane.setFont(new Font("Segoe UI", Font.PLAIN, 13));
        advancedTabs = new JTabbedPane();

        // Each tab is built defensively: a single failing panel must NOT abort the whole UI —
        // that would leave Burp with no AppSecHunter tab at all (the symptom we just debugged).
        // On failure the panel is replaced by a visible error placeholder, and the exact cause is
        // logged to BOTH the Output and the Errors panes so it's diagnosable from either one.

        // Task tab: a conversation with the agent, which has Burp's data and our checks as its tools.
        try {
            chatPanel = new ChatPanel(new ChatHost());
            mainTabbedPane.addTab(I18n.t("tab.task"), chatPanel);
        } catch (Throwable t) {
            logUiBuildError("Task", t);
            mainTabbedPane.addTab(I18n.t("tab.task"), buildErrorPanel("Task", t));
        }

        // Findings tab - single global view of ALL findings (engine, scans, multi-session)
        try {
            globalFindingsPanel = new FindingsPanel(callbacks, helpers, databaseManager);
            globalFindingsPanel.setAiClient(aiClient);
            scanManager.setFindingsPanel(globalFindingsPanel);
            mainTabbedPane.addTab(I18n.t("tab.findings"), globalFindingsPanel);
        } catch (Throwable t) {
            logUiBuildError("Findings", t);
            mainTabbedPane.addTab(I18n.t("tab.findings"), buildErrorPanel("Findings", t));
        }

        // ---- Advanced: everything that is not the task ---------------------------------------------
        // Full scan = the fixed, fully automatic run over one target.
        try {
            taskPanel = new TaskPanel(new TaskHost());
            advancedTabs.addTab(I18n.t("tab.fullscan"), taskPanel);
        } catch (Throwable t) {
            logUiBuildError("Full scan", t);
            advancedTabs.addTab(I18n.t("tab.fullscan"), buildErrorPanel("Full scan", t));
        }

        // Other scans = the launcher for a single request / one domain plus the live run list. The
        // background hunter and the copilot put their runs here too.
        try {
            detectionPanel = new DetectionPanel();
            detectionPanel.setLauncherActions(
                null, // a whole-application scan is a task now; it starts from the Task tab
                () -> pickRequestThen(I18n.t("scan.launch.thisreq"), this::startFullScan),
                () -> pickRequestThen(I18n.t("scan.launch.domain"), this::startSiteScan)
            );
            advancedTabs.addTab(I18n.t("tab.runs"), detectionPanel);
        } catch (Throwable t) {
            logUiBuildError("Scanner", t);
            advancedTabs.addTab(I18n.t("tab.runs"), buildErrorPanel("Scanner", t));
        }

        // Authorization Matrix - role × endpoint access-control grid, and where identities are managed
        try {
            authMatrixPanel = new burp.authz.AuthMatrixPanel();
            authMatrixPanel.setSessionTester(multiSessionTester); // Faz 4: embedded identity manager
            authMatrixPanel.setLoginAccess(callbacks, helpers, stdout, stderr, settingsManager);
            advancedTabs.addTab(I18n.t("tab.authmatrix"), authMatrixPanel);
        } catch (Throwable t) {
            logUiBuildError("Authorization Matrix", t);
            advancedTabs.addTab(I18n.t("tab.authmatrix"), buildErrorPanel("Authorization Matrix", t));
        }

        // Copilot - ambient security copilot (opportunities feed + context-aware chat)
        try {
            assistantPanel = new AssistantPanel(callbacks, aiClient, scanManager, databaseManager,
                    targetModel, opportunityQueue, detectionPanel, settingsManager, stdout, stderr);
            advancedTabs.addTab(I18n.t("tab.copilot"), assistantPanel);
            // Feed every confirmed (non-suppressed) finding to the Copilot so it can announce IDOR/BOLA.
            // Field-deref (not a method ref) so it auto-follows the panel rebuilt on a language switch.
            scanManager.setFindingObserver((f, m) -> {
                AssistantPanel ap = assistantPanel;
                if (ap != null) ap.onFindingReported(f, m);
            });
        } catch (Throwable t) {
            logUiBuildError("Copilot", t);
            advancedTabs.addTab(I18n.t("tab.copilot"), buildErrorPanel("Copilot", t));
        }
        mainTabbedPane.addTab(I18n.t("tab.advanced"), advancedTabs);

        openSavedTasks(); // after the Findings tab: the tasks' findings go back into it

        // Settings tab
        try {
            settingsPanel = new SettingsPanel(
                callbacks,
                helpers,
                scanManager,
                aiClient,
                databaseManager,
                settingsManager,
                stdout,
                stderr
            );
            settingsPanel.setLanguageApplyHook(this::applyLanguage); // live language switch
            mainTabbedPane.addTab(I18n.t("tab.settings"), settingsPanel);
        } catch (Throwable t) {
            logUiBuildError("Settings", t);
            mainTabbedPane.addTab(I18n.t("tab.settings"), buildErrorPanel("Settings", t));
        }

        // The task screen is the primary interface
        if (mainTabbedPane.getTabCount() > 0) {
            mainTabbedPane.setSelectedIndex(0);
        }
    }

    /**
     * Report a panel-build failure to BOTH the Output and the Errors panes. Burp routes
     * {@code stdout}/{@code stderr} to two separate sub-tabs; a stack trace printed only to
     * stderr is invisible to anyone looking at Output, so we name the failure in both.
     */
    private void logUiBuildError(String panel, Throwable t) {
        stdout.println("[✗] UI panel '" + panel + "' failed to build: " + t
                + "  (full stack trace in the Errors tab)");
        stderr.println("[✗] UI panel '" + panel + "' failed to build:");
        t.printStackTrace(stderr);
    }

    /**
     * A visible placeholder shown in place of a panel that threw during construction, so the user
     * gets a working AppSecHunter tab (with the healthy panels) plus an on-screen explanation of
     * what went wrong instead of a silently missing tab.
     */
    private Component buildErrorPanel(String panel, Throwable t) {
        java.io.StringWriter sw = new java.io.StringWriter();
        t.printStackTrace(new PrintWriter(sw));
        JTextArea area = new JTextArea(
                "The \"" + panel + "\" panel failed to load.\n\n"
                + "This is a bug in the extension, not your setup. The other tabs still work.\n"
                + "Full details (also in Extensions → AppSecHunter → Errors):\n\n"
                + sw);
        area.setEditable(false);
        area.setFont(new Font("Monospaced", Font.PLAIN, 12));
        area.setBorder(BorderFactory.createEmptyBorder(16, 16, 16, 16));
        return new JScrollPane(area);
    }

    /**
     * Apply a language change live (called from SettingsPanel save ONLY when the language actually
     * changed). The task screen redraws itself in place, so a running task keeps running. The run list
     * ({@link DetectionPanel}) is fully I18nUI-bound and is referenced by the background hunter / copilot,
     * so it is NEVER recreated — only re-localized in place (active runs survive). The other panels mix
     * plain {@code I18n.t(...)} literals the relocalize walker can't reach, so they are disposed (timers)
     * and rebuilt fresh in the new language, re-wired exactly as in {@link #createUI()}. Findings are
     * carried over to the new panel; copilot/matrix views reset.
     */
    private void applyLanguage() {
        SwingUtilities.invokeLater(() -> {
            I18n.setLang(settingsManager.getSettings().getLanguage());

            // Scanner tab: re-localize in place (keep the instance + its active runs).
            if (detectionPanel != null) {
                burp.i18n.I18nUI.relocalize(detectionPanel);
                detectionPanel.applyLanguage();
            }

            final int selected = mainTabbedPane.getSelectedIndex();

            if (chatPanel != null) {
                chatPanel.applyLanguage(); // same instance: conversations keep running
                if (taskKeeper != null) showKeeping(keeping);
            }
            if (taskPanel != null) taskPanel.applyLanguage(); // same instance: a running task keeps running

            // Findings — dispose old timer, rebuild, re-register as the global sink.
            FindingsPanel previousFindings = globalFindingsPanel;
            if (previousFindings != null) previousFindings.cleanup();
            globalFindingsPanel = new FindingsPanel(callbacks, helpers, databaseManager);
            globalFindingsPanel.setAiClient(aiClient);
            globalFindingsPanel.adoptFrom(previousFindings); // keep the engagement's findings on screen
            scanManager.setFindingsPanel(globalFindingsPanel);
            mainTabbedPane.setComponentAt(TAB_FINDINGS, globalFindingsPanel);

            // Authorization Matrix (inside Advanced).
            authMatrixPanel = new burp.authz.AuthMatrixPanel();
            authMatrixPanel.setSessionTester(multiSessionTester);
            authMatrixPanel.setLoginAccess(callbacks, helpers, stdout, stderr, settingsManager);
            advancedTabs.setComponentAt(ADV_MATRIX, authMatrixPanel);
            synchronized (BurpExtender.this) {
                if (chatServices != null) chatServices.ops = new burp.task.BurpScanOps(scanManager, helpers, multiSessionTester, authMatrixPanel);
            }

            // Copilot (inside Advanced) — stop old refresh timer, rebuild, re-attach the hunter.
            AssistantPanel previousAssistant = assistantPanel;
            if (previousAssistant != null) previousAssistant.stopRefreshTimer();
            assistantPanel = new AssistantPanel(callbacks, aiClient, scanManager, databaseManager,
                    targetModel, opportunityQueue, detectionPanel, settingsManager, stdout, stderr);
            // Keep the open conversation (and any answer still on its way) across the language switch.
            assistantPanel.adoptFrom(previousAssistant);
            if (backgroundHunter != null) assistantPanel.setHunter(backgroundHunter);
            assistantPanel.setIntrusiveConsent(this::confirmIntrusiveIfNeeded);
            advancedTabs.setComponentAt(ADV_COPILOT, assistantPanel);

            // Settings — rebuild, re-wire its apply hooks.
            settingsPanel = new SettingsPanel(callbacks, helpers, scanManager, aiClient,
                    databaseManager, settingsManager, stdout, stderr);
            settingsPanel.setAmbientApplyHook(this::applyAmbientToggles);
            settingsPanel.setLanguageApplyHook(this::applyLanguage);
            mainTabbedPane.setComponentAt(TAB_SETTINGS, settingsPanel);

            // Re-caption tabs + restore the previously selected tab.
            for (int i = 0; i < TAB_KEYS.length && i < mainTabbedPane.getTabCount(); i++) {
                mainTabbedPane.setTitleAt(i, I18n.t(TAB_KEYS[i]));
            }
            for (int i = 0; i < ADVANCED_TAB_KEYS.length && i < advancedTabs.getTabCount(); i++) {
                advancedTabs.setTitleAt(i, I18n.t(ADVANCED_TAB_KEYS[i]));
            }
            if (selected >= 0 && selected < mainTabbedPane.getTabCount()) {
                mainTabbedPane.setSelectedIndex(selected);
            }
            mainTabbedPane.revalidate();
            mainTabbedPane.repaint();
            stdout.println("[*] UI language → " + I18n.code() + " (deep panels rebuilt)");
        });
    }
    
    /**
     * Get tab caption for Burp Suite
     */
    @Override
    public String getTabCaption() {
        return "AppSecHunter";
    }
    
    /**
     * Get UI component for Burp Suite
     */
    @Override
    public Component getUiComponent() {
        return mainTabbedPane;
    }
    
    /**
     * HTTP listener - for background scanning
     */
    @Override
    public void processHttpMessage(int toolFlag, boolean messageIsRequest,
                                   IHttpRequestResponse messageInfo) {
        // Only process Proxy responses
        if (messageIsRequest || toolFlag != IBurpExtenderCallbacks.TOOL_PROXY) {
            return;
        }

        Settings settings = settingsManager.getSettings();

        // Ambient passive triage: non-blocking hand-off to the triage worker (LLM-free).
        if (settings.isAmbientEnabled() && ambientCoordinator != null) {
            ambientCoordinator.onProxyResponse(messageInfo);
        }

        // Legacy per-response AI auto-scan (kept behind its own flag; default OFF).
        if (settings.isAutoScanEnabled()) {
            new Thread(() -> {
                try {
                    scanManager.backgroundScan(messageInfo);
                } catch (Exception e) {
                    stderr.println("[✗] Background scan error: " + e.getMessage());
                }
            }).start();
        }
    }
    
    /**
     * Context menu factory - right-click menu
     */
    @Override
    public java.util.List<JMenuItem> createMenuItems(IContextMenuInvocation invocation) {
        java.util.List<JMenuItem> menuItems = new java.util.ArrayList<>();

        // Only show for requests
        byte context = invocation.getInvocationContext();
        if (context == IContextMenuInvocation.CONTEXT_MESSAGE_EDITOR_REQUEST ||
            context == IContextMenuInvocation.CONTEXT_MESSAGE_VIEWER_REQUEST ||
            context == IContextMenuInvocation.CONTEXT_PROXY_HISTORY ||
            context == IContextMenuInvocation.CONTEXT_TARGET_SITE_MAP_TABLE) {

            // ===== One submenu, 3 items. One click = everything runs in the background. =====
            JMenu menu = new JMenu("AppSecHunter");
            boolean aiOn = isAiConfigured();

            // Give the request to the agent; the user says what to do with it.
            JMenuItem toChat = new JMenuItem(I18n.t("menu.chat"));
            toChat.setToolTipText(I18n.t("menu.chat.tip"));
            toChat.addActionListener(e -> attachToChat(invocation.getSelectedMessages()));
            menu.add(toChat);

            // 1) THE button: run every campaign in the background with a single confirm.
            JMenuItem everything = new JMenuItem(I18n.t("menu.everything"));
            everything.setToolTipText(I18n.t("menu.everything.tip")
                    + (aiOn ? I18n.t("menu.everything.tip.ai") : I18n.t("menu.everything.tip.noai")));
            everything.addActionListener(e -> {
                IHttpRequestResponse[] messages = invocation.getSelectedMessages();
                if (messages != null && messages.length > 0) offerTask(messages[0]);
            });
            menu.add(everything);

            // 2) Quick path: just the selected request, no site-wide campaigns.
            JMenuItem thisReq = new JMenuItem(I18n.t("menu.thisreq"));
            thisReq.setToolTipText(I18n.t("menu.thisreq.tip") + (aiOn ? I18n.t("menu.thisreq.tip.ai") : ""));
            thisReq.addActionListener(e -> {
                IHttpRequestResponse[] messages = invocation.getSelectedMessages();
                if (messages != null && messages.length > 0) startFullScan(messages[0]);
            });
            menu.add(thisReq);

            menu.addSeparator();

            // 3) Optional helper: register this request's identity as a role for the matrix.
            JMenuItem addSessionItem = new JMenuItem(I18n.t("menu.addsession"));
            addSessionItem.setToolTipText(I18n.t("menu.addsession.tip"));
            addSessionItem.addActionListener(e -> {
                IHttpRequestResponse[] messages = invocation.getSelectedMessages();
                if (messages != null && messages.length > 0) addSessionFromRequest(messages[0]);
            });
            menu.add(addSessionItem);

            // 4) Faz 2: capture this request as an ENCRYPTED login profile for auto re-login on logout.
            JMenuItem loginProfileItem = new JMenuItem(I18n.t("menu.loginprofile"));
            loginProfileItem.setToolTipText(I18n.t("menu.loginprofile.tip"));
            loginProfileItem.addActionListener(e -> {
                IHttpRequestResponse[] messages = invocation.getSelectedMessages();
                if (messages != null && messages.length > 0) captureLoginProfile(messages[0]);
            });
            menu.add(loginProfileItem);

            // 5) Burp AI style read-only helpers: explain the selection, explore this request.
            menu.addSeparator();
            addAiTaskItems(menu, invocation, true);

            menuItems.add(menu);

        } else if (context == IContextMenuInvocation.CONTEXT_MESSAGE_EDITOR_RESPONSE ||
                   context == IContextMenuInvocation.CONTEXT_MESSAGE_VIEWER_RESPONSE) {
            JMenu menu = new JMenu("AppSecHunter");
            addAiTaskItems(menu, invocation, false);
            menuItems.add(menu);

        } else if (context == IContextMenuInvocation.CONTEXT_SCANNER_RESULTS) {
            IScanIssue[] issues = invocation.getSelectedIssues();
            if (issues != null && issues.length > 0) {
                JMenu menu = new JMenu("AppSecHunter");
                JMenuItem exploreIssue = new JMenuItem(I18n.t("menu.ai.exploreIssue"));
                exploreIssue.setToolTipText(I18n.t("menu.ai.exploreIssue.tip"));
                exploreIssue.addActionListener(e -> exploreIssueWithAi(issues[0]));
                menu.add(exploreIssue);
                menuItems.add(menu);
            }
        }

        return menuItems;
    }

    /** "Explain selection" (only when text is selected) and "Explore this request". Read-only. */
    private void addAiTaskItems(JMenu menu, IContextMenuInvocation invocation, boolean inRequest) {
        int[] bounds = invocation.getSelectionBounds();
        boolean hasSelection = bounds != null && bounds.length == 2 && bounds[1] > bounds[0];
        if (hasSelection) {
            JMenuItem explain = new JMenuItem(I18n.t("menu.ai.explain"));
            explain.setToolTipText(I18n.t("menu.ai.explain.tip"));
            explain.addActionListener(e -> {
                IHttpRequestResponse[] messages = invocation.getSelectedMessages();
                if (messages == null || messages.length == 0) return;
                byte[] raw = inRequest ? messages[0].getRequest() : messages[0].getResponse();
                if (raw == null) return;
                int start = Math.max(0, Math.min(bounds[0], raw.length));
                int end = Math.max(start, Math.min(bounds[1], raw.length));
                // Bounds are byte offsets; decode the slice and the whole message as UTF-8.
                String all = new String(raw, java.nio.charset.StandardCharsets.UTF_8);
                String selected = new String(raw, start, end - start, java.nio.charset.StandardCharsets.UTF_8);
                runAiTask(I18n.t("menu.ai.explain.title", shorten(selected, 60)),
                        burp.llm.ExplorePrompts.explainSelection(selected, inRequest, all, I18n.isTr()));
            });
            menu.add(explain);
        }
        JMenuItem explore = new JMenuItem(I18n.t("menu.ai.explore"));
        explore.setToolTipText(I18n.t("menu.ai.explore.tip"));
        explore.addActionListener(e -> {
            IHttpRequestResponse[] messages = invocation.getSelectedMessages();
            if (messages == null || messages.length == 0 || messages[0].getRequest() == null) return;
            IHttpRequestResponse m = messages[0];
            String url;
            try { url = helpers.analyzeRequest(m).getUrl().toString(); } catch (Exception ex) { url = ""; }
            runAiTask(I18n.t("menu.ai.explore.title", url),
                    burp.llm.ExplorePrompts.exploreRequest(bytesToString(m.getRequest()),
                            bytesToString(m.getResponse()), I18n.isTr()));
        });
        menu.add(explore);
    }

    /** "Explore issue" for a Burp Scanner finding. Read-only. */
    private void exploreIssueWithAi(IScanIssue issue) {
        IHttpRequestResponse[] evidence = issue.getHttpMessages();
        IHttpRequestResponse first = (evidence != null && evidence.length > 0) ? evidence[0] : null;
        String url = issue.getUrl() == null ? "" : issue.getUrl().toString();
        runAiTask(I18n.t("menu.ai.exploreIssue.title", issue.getIssueName()),
                burp.llm.ExplorePrompts.exploreIssue(issue.getIssueName(), issue.getSeverity(),
                        issue.getConfidence(), url, issue.getIssueDetail(),
                        first == null ? "" : bytesToString(first.getRequest()),
                        first == null ? "" : bytesToString(first.getResponse()), I18n.isTr()));
    }

    /** Open the Copilot tab and hand it the task; tells the user when no AI provider is set up. */
    private void runAiTask(String title, burp.llm.ExplorePrompts.Prompt prompt) {
        SwingUtilities.invokeLater(() -> {
            if (!isAiConfigured()) {
                JOptionPane.showMessageDialog(mainTabbedPane, I18n.t("menu.ai.notConfigured"),
                        "AppSecHunter", JOptionPane.INFORMATION_MESSAGE);
                return;
            }
            AssistantPanel ap = assistantPanel;
            if (ap == null) return;
            showAdvanced(ap);
            ap.startTask(title, prompt);
        });
    }

    private static String bytesToString(byte[] b) {
        return b == null ? "" : new String(b, java.nio.charset.StandardCharsets.UTF_8);
    }

    private static String shorten(String s, int max) {
        String one = s.replaceAll("\\s+", " ").trim();
        return one.length() <= max ? one : one.substring(0, max) + "…";
    }

    
    /**
     * Passive scanner - for Burp Scanner integration
     */
    @Override
    public java.util.List<IScanIssue> doPassiveScan(IHttpRequestResponse baseRequestResponse) {
        // AppSecHunter uses active scanning through UI
        // Return null to not interfere with Burp's native scanner
        return null;
    }
    
    /**
     * Active scanner - not implemented
     */
    @Override
    public java.util.List<IScanIssue> doActiveScan(IHttpRequestResponse baseRequestResponse,
                                                    IScannerInsertionPoint insertionPoint) {
        return null;
    }
    
    /**
     * Consolidate duplicate issues
     */
    @Override
    public int consolidateDuplicateIssues(IScanIssue existingIssue, IScanIssue newIssue) {
        // If same issue name and URL, consider them duplicate
        if (existingIssue.getIssueName().equals(newIssue.getIssueName()) &&
            existingIssue.getUrl().equals(newIssue.getUrl())) {
            return -1; // Issues are the same
        }
        return 0; // Issues are different
    }
    


    /**
     * One-click background scan: the deterministic engine (all modules) and, if AI
     * is configured, the playbook-driven AI pentester — both on background threads.
     * Few foreground clicks, lots of background work.
     */
    private void startFullScan(IHttpRequestResponse message) {
        if (!confirmSeedScope(message)) return;
        if (!confirmIntrusiveIfNeeded()) {
            stdout.println("[*] Tara iptal (agresif test onayı reddedildi)");
            return;
        }
        String url = helpers.analyzeRequest(message).getUrl().toString();
        boolean aiOn = isAiConfigured();
        SwingUtilities.invokeLater(() -> {
            showAdvanced(detectionPanel);
            // Deterministic module scan is opt-in (default OFF — it is the WAF-tripping probe barrage);
            // default scan is AI-only.
            if (settingsManager.getSettings().isHeuristicScanEnabled()) {
                DetectionRunView view = detectionPanel.beginSingle(url);
                scanManager.runActiveScan(message, view);          // deterministic (background)
            }
            if (aiOn) {
                DetectionRunView aiView = detectionPanel.beginSingle(url + "  ·  AI");
                scanManager.runPlaybookHunt(message, aiView);      // AI pentester (background)
            }
        });
        stdout.println("[*] Full background scan started (AI"
                + (settingsManager.getSettings().isHeuristicScanEnabled() ? " + deterministic" : "-only") + "): " + url);
    }

    /** Deterministic whole-site + proxy-history scan for the seed request's host (shows as a run). */
    private void startSiteScan(IHttpRequestResponse message) {
        if (!confirmSeedScope(message)) return;
        if (!confirmIntrusiveIfNeeded()) {
            stdout.println("[*] Site taraması iptal (agresif test onayı reddedildi)");
            return;
        }
        String host = helpers.analyzeRequest(message).getUrl().getHost();
        SwingUtilities.invokeLater(() -> {
            showAdvanced(detectionPanel);
            if (settingsManager.getSettings().isHeuristicScanEnabled()) {
                scanManager.runSiteScan(message, detectionPanel.beginSite(host + " (site+history)"));
            } else {
                // AI-only default: agentic per-endpoint playbook hunt across the site instead of the
                // deterministic module barrage.
                scanManager.runSiteHunt(message, "both", detectionPanel.beginSite(host + " (site+history · AI)"));
            }
        });
        stdout.println("[*] Site+history scan started: " + host);
    }

    /**
     * Show a Proxy-history picker (recent 50, newest first) and run {@code action} on the chosen
     * request. Shared by the Scanner tab's launcher buttons (Hepsini Tara / Tara — Sadece bu istek /
     * Scan Domain) so each one starts a campaign that surfaces in the active-scan run list.
     */
    private void pickRequestThen(String title, java.util.function.Consumer<IHttpRequestResponse> action) {
        IHttpRequestResponse[] history = callbacks.getProxyHistory();
        if (history == null || history.length == 0) {
            JOptionPane.showMessageDialog(mainTabbedPane,
                    I18n.t("dialog.pick.emptyHistory"),
                    title, JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        JDialog dialog = new JDialog((Frame) SwingUtilities.getWindowAncestor(mainTabbedPane),
                title + " — " + I18n.t("dialog.pick.titleSuffix"), true);
        dialog.setSize(640, 420);
        dialog.setLocationRelativeTo(mainTabbedPane);

        JPanel content = new JPanel(new BorderLayout(10, 10));
        content.setBorder(BorderFactory.createEmptyBorder(14, 14, 14, 14));
        content.add(new JLabel(I18n.t("dialog.pick.selectLabel")), BorderLayout.NORTH);

        DefaultListModel<String> model = new DefaultListModel<>();
        int start = Math.max(0, history.length - 50);
        for (int i = history.length - 1; i >= start; i--) {
            try {
                IRequestInfo info = helpers.analyzeRequest(history[i]);
                String url = info.getUrl().toString();
                model.addElement(info.getMethod() + "  " + (url.length() > 80 ? url.substring(0, 80) + "…" : url));
            } catch (Exception ignore) {
                model.addElement(I18n.t("dialog.pick.unparsable"));
            }
        }
        JList<String> list = new JList<>(model);
        list.setFont(new Font("Consolas", Font.PLAIN, 12));
        list.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        list.setSelectedIndex(0);
        content.add(new JScrollPane(list), BorderLayout.CENTER);

        JButton run = new JButton(I18n.t("dialog.pick.run"));
        run.addActionListener(e -> {
            int sel = list.getSelectedIndex();
            if (sel < 0) { JOptionPane.showMessageDialog(dialog, I18n.t("dialog.pick.selectOne")); return; }
            int idx = history.length - 1 - sel;   // list is newest-first
            dialog.dispose();
            if (idx >= 0 && idx < history.length) action.accept(history[idx]);
        });
        JButton cancel = new JButton(I18n.t("dialog.pick.cancel"));
        cancel.addActionListener(e -> dialog.dispose());

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        buttons.add(cancel);
        buttons.add(run);
        content.add(buttons, BorderLayout.SOUTH);

        dialog.setContentPane(content);
        dialog.setVisible(true);
    }

    /**
     * True if the settings hold what a call to the selected provider needs: URL, model and, where the
     * provider requires one, a key (its presence only). Says nothing about whether the model answers — that
     * is {@link #aiReadiness}'s connection check.
     */
    private boolean isAiConfigured() {
        try {
            return burp.task.AiReadiness.assess(settingsManager.getSettings()).configured();
        } catch (Exception e) {
            return false;
        }
    }

    /** The task screen's AI connection check and its short-lived cache (keyed to the current settings). */
    private final burp.task.AiReadiness aiReadiness = new burp.task.AiReadiness(
            () -> burp.task.AiReadiness.probeSettings(settingsManager.getSettings(), burp.task.AiReadiness.PROBE_TIMEOUT_S),
            () -> burp.task.AiReadiness.secretsOf(settingsManager.getSettings()));

    // ================================================================== the task screen

    /** Show {@code inner} (one of the Advanced tabs). EDT only. */
    private void showAdvanced(Component inner) {
        if (mainTabbedPane == null || advancedTabs == null || inner == null) return;
        if (advancedTabs.indexOfComponent(inner) < 0) return;
        mainTabbedPane.setSelectedComponent(advancedTabs);
        advancedTabs.setSelectedComponent(inner);
    }

    /** Right-click → "scan everything": open the task screen with this request as the starting point. */
    private void offerTask(IHttpRequestResponse seed) {
        SwingUtilities.invokeLater(() -> {
            if (taskPanel == null || seed == null) return;
            showAdvanced(taskPanel);
            boolean inScope;
            String label;
            try {
                java.net.URL u = helpers.analyzeRequest(seed).getUrl();
                label = targetLabel(u.getProtocol(), u.getHost(), u.getPort());
                inScope = callbacks.isInScope(u);
            } catch (Exception e) {
                stderr.println("[!] Görev hedefi okunamadı: " + e.getMessage());
                return;
            }
            if (!taskPanel.offer(new TaskPanel.Target(label, seed, inScope))) {
                JOptionPane.showMessageDialog(mainTabbedPane, I18n.t("task.ui.busy"),
                        "AppSecHunter", JOptionPane.INFORMATION_MESSAGE);
            }
        });
    }

    /** "host" or "host:port" — the port only when it is not the scheme's own. */
    static String targetLabel(String protocol, String host, int port) {
        boolean https = "https".equalsIgnoreCase(protocol);
        boolean defaultPort = port <= 0 || (https && port == 443) || (!https && port == 80);
        return defaultPort ? host : host + ":" + port;
    }

    /** At most this many requests join one message; a whole site map selection is a scan, not an attachment. */
    private static final int MAX_ATTACH = 10;

    /** EDT. */
    private void attachToChat(IHttpRequestResponse[] messages) {
        if (messages == null || messages.length == 0 || chatPanel == null) return;
        if (afterRestore != null) { // the saved tasks still have to say which "a…" ids are taken
            afterRestore.add(() -> attachToChat(messages));
            return;
        }
        StringBuilder text = new StringBuilder();
        for (int i = 0; i < messages.length && i < MAX_ATTACH; i++) {
            if (messages[i] == null || messages[i].getRequest() == null) continue;
            text.append('@').append(chatServices().attach(messages[i])).append(' ');
            try {
                IRequestInfo info = helpers.analyzeRequest(messages[i]);
                String path = info.getUrl().getPath();
                text.append('(').append(info.getMethod()).append(' ').append(info.getUrl().getHost())
                        .append(path.length() > 80 ? path.substring(0, 80) + "…" : path).append(") ");
            } catch (Exception ignore) { }
        }
        if (text.length() == 0) return;
        mainTabbedPane.setSelectedComponent(chatPanel);
        chatPanel.attach(text.toString());
    }

    private burp.chat.TaskKeeper taskKeeper;
    private volatile boolean unloading;
    /** What waits for the saved tasks; null when they are there (or there is nothing to wait for). EDT only. */
    private java.util.List<Runnable> afterRestore;

    /** Bring back the tasks of this Burp project and keep them from now on. */
    private void openSavedTasks() {
        if (chatPanel == null) return;
        java.io.File dir = new java.io.File(System.getProperty("user.home"), ".appsechunter" + java.io.File.separator + "tasks");
        final ChatHost host = new ChatHost();
        afterRestore = new java.util.ArrayList<>();
        burp.chat.TaskKeeper keeper = new burp.chat.TaskKeeper(dir, new burp.chat.TaskKeeper.Seal() {
            @Override public byte[] seal(byte[] plain) throws Exception { return credentialStore.seal(plain); }
            @Override public byte[] open(byte[] sealed) throws Exception { return credentialStore.open(sealed); }
        }, () -> BurpProject.await(60_000, () -> unloading), stderr::println);
        taskKeeper = keeper;
        showKeeping(null);
        keeper.start(host::create, tasks -> SwingUtilities.invokeLater(() -> {
            chatPanel.restore(tasks);
            for (burp.chat.Conversation c : tasks) {
                for (burp.chat.Entry e : c.entries()) {
                    if (e.finding != null && globalFindingsPanel != null) globalFindingsPanel.addFinding(e.finding, exchangeOf(e.finding));
                }
            }
            java.util.List<Runnable> waiting = afterRestore;
            afterRestore = null;
            for (Runnable r : waiting) r.run();
        }), problem -> SwingUtilities.invokeLater(() -> showKeeping(problem)));
    }

    private burp.chat.TaskKeeper.Problem keeping;

    private void showKeeping(burp.chat.TaskKeeper.Problem problem) {
        keeping = problem;
        chatPanel.setKeepNote(problem == null ? I18n.t("chat.keep.ok", burp.chat.TaskKeeper.KEEP_DAYS)
                : I18n.t("chat.keep." + problem.name().toLowerCase(java.util.Locale.ROOT)), problem != null);
    }

    /** The request that shows a finding, from its own proof steps. */
    private static IHttpRequestResponse exchangeOf(Finding f) {
        for (burp.report.ReproStep s : f.getReproSteps()) {
            if (s.getRole() != burp.report.ReproStep.Role.ATTACK || !s.hasRequest()) continue;
            burp.spec.SyntheticHttpRequestResponse rr = new burp.spec.SyntheticHttpRequestResponse(s.getRequest(),
                    burp.chat.BurpChatEnv.service(s.getHost(), s.getPort(), s.isHttps()));
            rr.setResponse(s.getResponse());
            return rr;
        }
        return null;
    }

    private burp.chat.BurpChatEnv.Services chatServices;

    /** What the agent's tools stand on; one for all conversations. */
    private synchronized burp.chat.BurpChatEnv.Services chatServices() {
        if (chatServices == null) {
            burp.chat.BurpChatEnv.Services x = new burp.chat.BurpChatEnv.Services();
            x.callbacks = callbacks;
            x.helpers = helpers;
            x.settings = settingsManager::getSettings;
            x.scans = scanManager;
            x.ops = new burp.task.BurpScanOps(scanManager, helpers, multiSessionTester, authMatrixPanel);
            x.sessions = multiSessionTester;
            x.requests = new burp.ai.AITestingAgent(callbacks, helpers, aiClient, stdout, stderr);
            x.verifier = new burp.ai.AIFalsePositiveFilter(aiClient, helpers, stdout, stderr);
            x.seeds = host -> {
                for (TaskPanel.Target t : new TaskHost().targets()) {
                    if (t.seed != null && burp.chat.BurpChatEnv.hostMatches(t.seed.getHttpService(), host)) return t.seed;
                }
                return null;
            };
            x.findings = () -> globalFindingsPanel == null ? new java.util.ArrayList<Finding>() : globalFindingsPanel.getFindings();
            x.busy = this::holdHunter;
            chatServices = x;
        }
        return chatServices;
    }

    private int chatsWorking;
    private boolean hunterHeld;

    /** The background hunter shares the model and the request budget, so it waits while a conversation works. */
    private synchronized void holdHunter(boolean on) {
        burp.ambient.BackgroundHunter hunter = backgroundHunter;
        chatsWorking = Math.max(0, chatsWorking + (on ? 1 : -1));
        if (hunter == null) return;
        if (on && chatsWorking == 1 && hunter.isRunning() && !hunter.isPaused()) {
            hunter.pause();
            hunterHeld = true;
        } else if (chatsWorking == 0 && hunterHeld) {
            hunterHeld = false;
            if (hunter.isRunning()) hunter.resume();
        }
    }

    private final java.util.concurrent.atomic.AtomicInteger chatSeq = new java.util.concurrent.atomic.AtomicInteger();

    /** What the conversation screen asks of the extension. */
    private final class ChatHost implements ChatPanel.Host {

        @Override public void changed(burp.chat.Conversation c) { if (taskKeeper != null) taskKeeper.changed(c); }
        @Override public void deleted(burp.chat.Conversation c) { if (taskKeeper != null) taskKeeper.forget(c); }

        @Override public burp.chat.Conversation create() {
            Settings s = settingsManager.getSettings();
            burp.chat.Conversation c = new burp.chat.Conversation(this::ask,
                    new burp.chat.BurpChatEnv(chatServices(), "chat-" + chatSeq.incrementAndGet()), CHAT_CONTEXT_CHARS,
                    Math.max(120, s.getAgentTurnTimeoutSec()));
            c.setMode(s.getAgentControlMode());
            return c;
        }

        /** One model call. The agent's small per-step token limit would cut an answer short, hence the floor. */
        private String ask(java.util.List<AiApiClient.Message> messages) throws Exception {
            Settings s = settingsManager.getSettings();
            try {
                return aiClient.chatCompletion(messages, 0.3, Math.max(CHAT_REPLY_TOKENS, s.getEngineMaxTokens()), s.getAgentModel(), 1)
                        .getJSONArray("choices").getJSONObject(0).getJSONObject("message").optString("content", "");
            } catch (Exception e) {
                String m = String.valueOf(e.getMessage()).toLowerCase(java.util.Locale.ROOT);
                if (m.contains("429") || m.contains("too many requests") || m.contains("rate limit") || m.contains("meşgul")) {
                    throw new burp.chat.ChatModel.Busy(e.getMessage());
                }
                throw e;
            }
        }

        @Override public java.util.List<TaskPanel.Target> targets() { return new TaskHost().targets(); }
        @Override public String aiProblem() { return isAiConfigured() ? null : I18n.t("chat.ai.missing"); }
        @Override public java.util.List<String> skills() {
            java.util.List<String> out = new java.util.ArrayList<>();
            for (burp.playbook.Playbook p : burp.playbook.PlaybookLibrary.load(settingsManager.getSettings(), null).all()) out.add(p.id);
            return out;
        }
        @Override public boolean confirmTestEnvironment() { return BurpExtender.this.confirmTestEnvironment(); }
        @Override public void openFindings() { new TaskHost().openFindings(); }
        @Override public void openSettings() { new TaskHost().openSettings(); }
        @Override public void openFullScan() { if (taskPanel != null) showAdvanced(taskPanel); }

        @Override public void sendToRepeater(String target, byte[] request, String name) {
            if (request == null) return;
            // The conversation may have moved to another host since: the request itself names where it belongs.
            for (String h : helpers.analyzeRequest(request).getHeaders()) {
                if (h.regionMatches(true, 0, "host:", 0, 5)) target = h.substring(5).trim();
            }
            if (target == null || target.trim().isEmpty()) return;
            for (TaskPanel.Target t : targets()) {
                if (t.seed == null || !burp.chat.BurpChatEnv.hostMatches(t.seed.getHttpService(), target)) continue;
                IHttpService svc = t.seed.getHttpService();
                callbacks.sendToRepeater(svc.getHost(), svc.getPort(), "https".equalsIgnoreCase(svc.getProtocol()), request, name);
                return;
            }
            // A restored task's host may have no traffic in this Burp. The scheme is then a guess the user can see.
            String[] hp = target.split(":", 2);
            int port = hp.length == 2 && hp[1].matches("\\d{1,5}") ? Integer.parseInt(hp[1]) : 443;
            callbacks.sendToRepeater(hp[0], port, port != 80, request, name);
        }
    }

    /** About 12 000 tokens of conversation: fits the smaller local models as well. */
    private static final int CHAT_CONTEXT_CHARS = 48_000;
    private static final int CHAT_REPLY_TOKENS = 1500;

    /** What the full-scan screen asks of the extension. */
    private final class TaskHost implements TaskPanel.Host {

        /** How many of a host's newest requests are looked at to find a good starting request. */
        private static final int SEED_LOOKBACK = 40;
        private static final int MAX_TARGETS = 30;

        /**
         * One entry per host in the Proxy history. The starting request is the host's newest plain read
         * that was answered 2xx; failing that, its newest request. In-scope hosts come first.
         */
        @Override public java.util.List<TaskPanel.Target> targets() {
            IHttpRequestResponse[] history = callbacks.getProxyHistory();
            java.util.Map<String, IHttpRequestResponse> newest = new java.util.LinkedHashMap<>();
            java.util.Map<String, IHttpRequestResponse> good = new java.util.HashMap<>();
            java.util.Map<String, Integer> looked = new java.util.HashMap<>();
            java.util.Map<String, java.net.URL> roots = new java.util.HashMap<>();
            if (history != null) {
                for (int i = history.length - 1; i >= 0; i--) {
                    IHttpRequestResponse item = history[i];
                    if (item == null || item.getRequest() == null) continue;
                    IHttpService svc = item.getHttpService();
                    if (svc == null || svc.getHost() == null) continue;
                    String label = targetLabel(svc.getProtocol(), svc.getHost(), svc.getPort());
                    if (!newest.containsKey(label)) {
                        if (newest.size() >= MAX_TARGETS) continue;
                        newest.put(label, item);
                        try {
                            roots.put(label, new java.net.URL(svc.getProtocol(), svc.getHost(), svc.getPort(), "/"));
                        } catch (Exception ignore) { }
                    }
                    if (good.containsKey(label)) continue;
                    int n = looked.containsKey(label) ? looked.get(label) : 0;
                    if (n >= SEED_LOOKBACK) continue;
                    looked.put(label, n + 1);
                    try {
                        byte[] resp = item.getResponse();
                        if (resp == null) continue;
                        String method = helpers.analyzeRequest(item).getMethod();
                        int status = helpers.analyzeResponse(resp).getStatusCode();
                        if (burp.scan.MethodPolicy.isSafeRead(method) && status >= 200 && status < 300) {
                            good.put(label, item);
                        }
                    } catch (Exception ignore) { }
                }
            }
            java.util.List<TaskPanel.Target> in = new java.util.ArrayList<>();
            java.util.List<TaskPanel.Target> out = new java.util.ArrayList<>();
            for (java.util.Map.Entry<String, IHttpRequestResponse> e : newest.entrySet()) {
                IHttpRequestResponse seed = good.containsKey(e.getKey()) ? good.get(e.getKey()) : e.getValue();
                boolean inScope = false;
                try {
                    java.net.URL root = roots.get(e.getKey());
                    inScope = root != null && callbacks.isInScope(root);
                } catch (Exception ignore) { }
                (inScope ? in : out).add(new TaskPanel.Target(e.getKey(), seed, inScope));
            }
            in.addAll(out);
            return in;
        }

        /** A plain GET of the typed address, as Burp itself would write it. Nothing is sent here. */
        @Override public TaskPanel.Target manual(burp.task.ManualTarget a) {
            try {
                java.net.URL u = new java.net.URL(a.protocol, a.host, a.defaultPort() ? -1 : a.port, a.file);
                IHttpRequestResponse seed = new burp.spec.SyntheticHttpRequestResponse(helpers.buildHttpRequest(u),
                        helpers.buildHttpService(a.host, a.port, a.protocol));
                return new TaskPanel.Target(a.label(), seed, callbacks.isInScope(u), a);
            } catch (Exception e) {
                stderr.println("[!] Yazılan adres için istek kurulamadı: " + e.getClass().getSimpleName());
                return null;
            }
        }

        @Override public TaskPanel.Facts facts() {
            Settings s = settingsManager.getSettings();
            int profiles = 0, sessions = 0;
            try { profiles = s.getLoginProfiles().size(); } catch (Exception ignore) { }
            try { sessions = multiSessionTester == null ? 0 : multiSessionTester.getSessions().size(); } catch (Exception ignore) { }
            burp.task.AiReadiness.Config ai = burp.task.AiReadiness.assess(s);
            burp.task.AiReadiness.Probe probe = ai.configured()
                    ? aiReadiness.fresh(burp.task.AiReadiness.fingerprint(s)) : null;
            return new TaskPanel.Facts(profiles, sessions, ai.configured() ? aiLabel(s) : null,
                    s.isHeuristicScanEnabled(), ai.missing, probe);
        }

        /** One connection check for the current settings (or their fresh result). Off the EDT only. */
        @Override public burp.task.AiReadiness.Probe checkAi(boolean force) {
            Settings s = settingsManager.getSettings();
            if (!burp.task.AiReadiness.assess(s).configured()) return null;
            return aiReadiness.check(burp.task.AiReadiness.fingerprint(s), force);
        }

        /**
         * The confirmations a task still needs, then the task itself — not started. The start card already
         * states the plan and the mode, so a read-only task on an in-scope host asks nothing more. What can
         * do harm keeps its own explicit question: a host outside Burp's scope, the intrusive heuristic
         * tests, and sending state-changing requests.
         */
        @Override public burp.task.ScanTask prepare(TaskPanel.Target target, boolean testEnv,
                                                    burp.task.TaskListener listener) {
            final IHttpRequestResponse seed = target.seed;
            if (seed == null) return null;
            final Settings s = settingsManager.getSettings();
            final boolean heuristicOn = s.isHeuristicScanEnabled();
            // The screen has just checked the connection (off the EDT); read that result before any dialog,
            // so a slow answer to a question cannot let it go stale.
            final boolean aiConfigured = isAiConfigured();
            final burp.task.AiReadiness.Probe probe = aiConfigured
                    ? aiReadiness.fresh(burp.task.AiReadiness.fingerprint(s)) : null;
            final java.net.URL[] addToScope = {null};
            final java.util.List<MultiSessionTester.Account> allow = new java.util.ArrayList<>();
            final String host = seed.getHttpService().getHost();
            burp.task.TaskOptions options = burp.task.TaskGate.decide(new burp.task.TaskGate.Consents() {
                @Override public boolean scope() {
                    if (target.manual == null) return confirmSeedScope(seed);
                    try {
                        java.net.URL u = helpers.analyzeRequest(seed).getUrl();
                        if (callbacks.isInScope(u)) return true;
                        java.net.URL root = new java.net.URL(target.manual.origin() + "/");
                        if (!confirmManualScope(root)) return false;
                        addToScope[0] = root;
                        return true;
                    } catch (Exception e) {
                        stderr.println("[!] Kapsam kontrolü yapılamadı, görev başlatılmadı: " + e.getMessage());
                        return false;
                    }
                }

                @Override public boolean accounts() {
                    java.util.List<burp.authz.LoginProfile> profiles = s.getLoginProfiles();
                    java.util.List<MultiSessionTester.Account> foreign = multiSessionTester.accounts(profiles, host, false);
                    // The target has accounts of its own: those are the ones to test with, nothing to ask.
                    if (foreign.isEmpty() || !multiSessionTester.accounts(profiles, host, true).isEmpty()) return true;
                    Boolean use = askOtherSiteAccounts(foreign, host);
                    if (use == null) {
                        stdout.println("[*] Görev başlatılmadı (hesap sorusunda vazgeçildi)");
                        return false;
                    }
                    if (use) allow.addAll(foreign);
                    return true;
                }

                @Override public boolean intrusive() {
                    if (confirmIntrusiveIfNeeded()) return true;
                    stdout.println("[*] Görev başlatılmadı (agresif test onayı reddedildi)");
                    return false;
                }

                @Override public boolean testEnvironment() {
                    if (confirmTestEnvironment()) return true;
                    stdout.println("[*] Görev başlatılmadı (test ortamı onayı reddedildi)");
                    return false;
                }
            }, testEnv, heuristicOn, aiConfigured, probe);
            if (options == null) return null;
            // Only once every question was answered yes: a declined start must not leave the scope changed.
            if (addToScope[0] != null) {
                callbacks.includeInScope(addToScope[0]);
                stdout.println("[*] Burp kapsamına eklendi: " + addToScope[0]);
            }
            for (MultiSessionTester.Account a : allow) multiSessionTester.allow(a, host);
            if (options.aiUnreachable) {
                stdout.println("[*] AI modeline ulaşılamadı (" + probe.category + "): ajan adımı çalışmayacak");
            }
            stdout.println("[*] Görev: " + target.label + " · " + (testEnv
                    ? "TEST ORTAMI (durum-değiştiren istekler açık)"
                    : "SALT-OKUNUR (yalnız GET/HEAD/OPTIONS)"));
            return new burp.task.ScanTask(new burp.task.TaskContext(seed, options),
                    new burp.task.ScanStepExecutor(new burp.task.BurpScanOps(
                            scanManager, helpers, multiSessionTester, authMatrixPanel)),
                    yieldHunterTo(listener), stderr);
        }

        /**
         * One thing at a time: the autonomous background hunter shares the AI model and the request budget
         * with the task, so it waits while a task runs and carries on when the task ends. A hunter the user
         * already paused or switched off is left exactly as it was.
         */
        private burp.task.TaskListener yieldHunterTo(burp.task.TaskListener listener) {
            final burp.ambient.BackgroundHunter hunter = backgroundHunter;
            if (hunter == null || !hunter.isRunning() || hunter.isPaused()) return listener;
            hunter.pause();
            stdout.println("[*] Otonom avcı görev bitene kadar bekletildi");
            return burp.task.TaskListeners.thenRun(listener, () -> {
                if (hunter.isRunning()) {
                    hunter.resume();
                    stdout.println("[*] Otonom avcı kaldığı yerden sürüyor");
                }
            });
        }

        @Override public void openFindings() {
            if (globalFindingsPanel != null) mainTabbedPane.setSelectedComponent(globalFindingsPanel);
        }

        @Override public int sendToRepeater(Finding finding) {
            FindingsPanel fp = globalFindingsPanel;
            return FindingsPanel.openInRepeater(callbacks, finding, fp == null ? null : fp.requestResponseOf(finding));
        }

        @Override public void copyToClipboard(String text) {
            java.awt.datatransfer.StringSelection sel = new java.awt.datatransfer.StringSelection(text == null ? "" : text);
            java.awt.Toolkit.getDefaultToolkit().getSystemClipboard().setContents(sel, null);
        }

        /** The Findings tab's own confirmation and marking, so both views agree on what is a false positive. */
        @Override public boolean markFalsePositive(Finding finding) {
            FindingsPanel fp = globalFindingsPanel;
            return fp != null && fp.confirmAndMarkFalsePositive(finding, taskPanel);
        }

        @Override public void openIdentities() { showAdvanced(authMatrixPanel); }

        @Override public void openSettings() {
            if (settingsPanel != null) mainTabbedPane.setSelectedComponent(settingsPanel);
        }
    }

    /** "local · model", "gateway · model" or "vendor · model" — which model a task would talk to. */
    private static String aiLabel(Settings s) {
        return burp.task.AiReadiness.label(s);
    }

    /** Faz 4: explicit test-environment affirmation before sending mutating (PUT/DELETE/POST) requests. */
    private boolean confirmTestEnvironment() {
        int r = JOptionPane.showConfirmDialog(mainTabbedPane,
                I18n.t("dialog.testenv.message"),
                I18n.t("dialog.testenv.title"), JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
        return r == JOptionPane.YES_OPTION;
    }

    /**
     * Stronger consent for autonomous hunting: it sends background requests within a
     * budget. Shown for the whole-site hunt and when enabling the always-on hunter.
     */
    private boolean confirmAutonomousHuntConsent() {
        Settings s = settingsManager.getSettings();
        long tok = s.getAgentSiteTokenBudget();
        int min = s.getAgentSiteTimeBudgetMin();
        String budget = "Token bütçesi: " + (tok > 0 ? tok : "sınırsız")
                + "\nSüre: " + (min > 0 ? min + " dk" : "sınırsız")
                + "\nEşzamanlılık: " + s.getAgentSiteConcurrency()
                + "\nKapsam: " + (s.isAmbientScopeOnly() ? "yalnızca kapsam içi" : "Burp scope ayarına göre");
        int r = JOptionPane.showConfirmDialog(mainTabbedPane,
                "OTONOM AVLAMA arka planda otomatik test isteği gönderir.\n"
                        + "Yalnızca yetkili / kapsamdaki hedeflerde kullanın.\n\n" + budget
                        + "\n\nDevam edilsin mi?",
                "Otonom Avlama Onayı", JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
        return r == JOptionPane.YES_OPTION;
    }

    /**
     * Apply ambient toggles from Settings without a restart (invoked after Save).
     * Starts/stops the passive triage worker and the autonomous hunter to match the
     * persisted flags, refreshes the triage threshold, and gates the hunter on consent.
     */
    private void applyAmbientToggles() {
        Settings s = settingsManager.getSettings();
        // Rate limits apply to the RUNNING limiter at once (they used to take effect only after a reload,
        // so lowering "max requests/min" mid-engagement did nothing).
        if (scanManager != null) scanManager.applyRateSettings(s);
        if (passiveTriage != null) {
            passiveTriage.setMinScore(s.getAmbientMinScore());
        }
        if (ambientCoordinator != null) {
            if (s.isAmbientEnabled() && !ambientCoordinator.isRunning()) {
                ambientCoordinator.start();
            } else if (!s.isAmbientEnabled() && ambientCoordinator.isRunning()) {
                ambientCoordinator.stop();
            }
        }
        if (backgroundHunter != null) {
            boolean want = s.isAmbientHunterEnabled();
            if (want && !backgroundHunter.isRunning()) {
                if (confirmAutonomousHuntConsent()) {
                    backgroundHunter.start();
                } else {
                    s.setAmbientHunterEnabled(false);
                    settingsManager.saveSettings(s);
                }
            } else if (!want && backgroundHunter.isRunning()) {
                backgroundHunter.kill();
            }
        }
    }

    /**
     * A campaign runs against the seed request's whole host. With "use Burp scope" on, launching one from a
     * request that is NOT in Burp's target scope needs an explicit yes — so a stray right-click on a
     * third-party request (SSO, analytics, a partner API) cannot start active testing against it.
     * Returns true to proceed.
     */
    private boolean confirmSeedScope(IHttpRequestResponse seed) {
        try {
            Settings s = settingsManager.getSettings();
            if (s == null || !s.isUseBurpScope()) return true;
            java.net.URL u = helpers.analyzeRequest(seed).getUrl();
            if (callbacks.isInScope(u)) return true;
            int r = JOptionPane.showConfirmDialog(mainTabbedPane,
                    I18n.t("dialog.scope.outOfScope", u.getHost()),
                    I18n.t("dialog.scope.title"), JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
            if (r != JOptionPane.YES_OPTION) stdout.println("[*] Tarama iptal (host Burp kapsamında değil): " + u.getHost());
            return r == JOptionPane.YES_OPTION;
        } catch (Exception e) {
            stderr.println("[!] Kapsam kontrolü yapılamadı, tarama başlatılmadı: " + e.getMessage());
            return false;
        }
    }

    /**
     * A typed address outside Burp's scope: ask to add it. The crawl, JS and agent steps never send to a host
     * that is out of scope, so without this the task would start and find nothing.
     */
    private boolean confirmManualScope(java.net.URL root) {
        int r = JOptionPane.showConfirmDialog(mainTabbedPane, I18n.t("dialog.scope.manual", root),
                I18n.t("dialog.scope.title"), JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
        if (r != JOptionPane.YES_OPTION) stdout.println("[*] Görev başlatılmadı (kapsama ekleme reddedildi): " + root);
        return r == JOptionPane.YES_OPTION;
    }

    /** Accounts of another site: true = use them on {@code host} too, false = start without them, null = do not start. */
    private Boolean askOtherSiteAccounts(java.util.List<MultiSessionTester.Account> foreign, String host) {
        StringBuilder names = new StringBuilder();
        int shown = 0;
        for (MultiSessionTester.Account a : foreign) {
            if (++shown > 10) { names.append("\n• +").append(foreign.size() - 10); break; }
            names.append(names.length() == 0 ? "" : "\n").append("• ").append(a);
        }
        Object[] choices = {I18n.t("accounts.ask.without"), I18n.t("accounts.ask.use", host), I18n.t("accounts.ask.cancel")};
        int r = JOptionPane.showOptionDialog(mainTabbedPane, I18n.t("accounts.ask", names, host), I18n.t("accounts.ask.title"),
                JOptionPane.DEFAULT_OPTION, JOptionPane.WARNING_MESSAGE, null, choices, choices[0]);
        return r == 0 ? Boolean.FALSE : r == 1 ? Boolean.TRUE : null;
    }

    /**
     * If any intrusive test is enabled, ask the user to confirm (per scan).
     * Returns true to proceed, false to cancel the scan.
     */
    private boolean confirmIntrusiveIfNeeded() {
        Settings s = settingsManager.getSettings();
        if (s == null || !s.hasAnyIntrusiveEnabled()) {
            return true;
        }
        java.util.List<String> on = new java.util.ArrayList<>();
        if (s.isBruteForceEnabled()) on.add(I18n.t("dialog.intrusive.test.bruteforce"));
        if (s.isFileUploadTestEnabled()) on.add(I18n.t("dialog.intrusive.test.fileupload"));
        if (s.isSsrfActiveEnabled()) on.add(I18n.t("dialog.intrusive.test.ssrf"));
        int r = JOptionPane.showConfirmDialog(mainTabbedPane,
                I18n.t("dialog.intrusive.message", String.join("\n  • ", on)),
                I18n.t("dialog.intrusive.title"), JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
        return r == JOptionPane.YES_OPTION;
    }

    /**
     * Add session from request
     */
    private void addSessionFromRequest(IHttpRequestResponse message) {
        if (multiSessionTester == null) {
            stderr.println("[✗] MultiSessionTester null! Extension başlatılmadı.");
            return;
        }

        String role = javax.swing.JOptionPane.showInputDialog(
            null,
            I18n.t("dialog.addsession.prompt"),
            I18n.t("dialog.addsession.title"),
            javax.swing.JOptionPane.QUESTION_MESSAGE
        );

        if (role != null && !role.trim().isEmpty()) {
            // Extract tokens from request first
            Map<String, String> extractedTokens = extractAuthTokensFromRequest(message);

            String sessionId = multiSessionTester.addSession(
                role,
                "Burp Proxy'den eklenen oturum",
                extractedTokens,
                null,
                java.util.Collections.singletonList(message.getHttpService().getHost())
            );

            stdout.println("[✓] Oturum eklendi: " + role + " (" + sessionId + ")");
            stdout.println("[+] Token sayısı: " + extractedTokens.size());

            IRequestInfo reqInfo = helpers.analyzeRequest(message);
            String sessionName = reqInfo.getUrl().getHost();

            // Build token info for dialog
            StringBuilder tokenInfo = new StringBuilder();
            if (extractedTokens.isEmpty()) {
                tokenInfo.append("\n").append(I18n.t("dialog.addsession.noTokens"));
            } else {
                tokenInfo.append("\n\n").append(I18n.t("dialog.addsession.foundTokens"));
                for (Map.Entry<String, String> entry : extractedTokens.entrySet()) {
                    String value = entry.getValue();
                    if (value.length() > 40) {
                        value = value.substring(0, 40) + "...";
                    }
                    tokenInfo.append("\n  • ").append(entry.getKey()).append(": ").append(value);
                }
            }

            javax.swing.JOptionPane.showMessageDialog(
                null,
                I18n.t("dialog.addsession.success", role, sessionName, tokenInfo.toString()),
                I18n.t("dialog.addsession.success.title"),
                javax.swing.JOptionPane.INFORMATION_MESSAGE
            );
        }
    }

    /**
     * Faz 2: capture the selected request as an encrypted login profile (keyed by host) so the
     * SessionKeeper can auto re-login by replaying it when a session dies mid-scan.
     */
    private void captureLoginProfile(IHttpRequestResponse message) {
        if (credentialStore == null || message == null) {
            stderr.println("[✗] CredentialStore null! Extension başlatılmadı.");
            return;
        }
        try {
            IRequestInfo reqInfo = helpers.analyzeRequest(message);
            String host = reqInfo.getUrl().getHost();
            String role = javax.swing.JOptionPane.showInputDialog(null,
                    I18n.t("dialog.loginprofile.prompt", host),
                    I18n.t("dialog.loginprofile.title"), javax.swing.JOptionPane.QUESTION_MESSAGE);
            if (role == null || role.trim().isEmpty()) return;

            burp.session.LoginProfile p = new burp.session.LoginProfile();
            p.host = host;
            p.roleLabel = role.trim();
            p.capturedLoginRequest = message.getRequest();
            IHttpService svc = message.getHttpService();
            p.loginHost = svc.getHost();
            p.loginPort = svc.getPort();
            p.loginHttps = "https".equalsIgnoreCase(svc.getProtocol());
            credentialStore.save(p);

            javax.swing.JOptionPane.showMessageDialog(null,
                    I18n.t("dialog.loginprofile.success", host, p.roleLabel),
                    I18n.t("dialog.loginprofile.success.title"), javax.swing.JOptionPane.INFORMATION_MESSAGE);
            stdout.println("[✓] Login profile saved (encrypted) for " + host + " role=" + p.roleLabel);
        } catch (Exception ex) {
            stderr.println("[✗] Login profili kaydedilemedi: " + ex.getMessage());
            javax.swing.JOptionPane.showMessageDialog(null,
                    I18n.t("dialog.loginprofile.error", ex.getMessage()),
                    I18n.t("dialog.common.error.title"), javax.swing.JOptionPane.ERROR_MESSAGE);
        }
    }

    /**
     * Extract authentication tokens from request
     */
    private Map<String, String> extractAuthTokensFromRequest(IHttpRequestResponse request) {
        Map<String, String> tokens = new HashMap<>();

        try {
            IRequestInfo reqInfo = helpers.analyzeRequest(request);
            List<String> headers = reqInfo.getHeaders();

            for (String header : headers) {
                String lower = header.toLowerCase(java.util.Locale.ROOT);

                if (lower.startsWith("cookie:")) {
                    String cookieValue = header.substring(7).trim();
                    tokens.put("Cookie", cookieValue);
                }
                else if (lower.startsWith("authorization:")) {
                    String authValue = header.substring(14).trim();
                    tokens.put("Authorization", authValue);
                }
                else if (lower.startsWith("x-auth-token:")) {
                    String tokenValue = header.substring(13).trim();
                    tokens.put("X-Auth-Token", tokenValue);
                }
                else if (lower.startsWith("x-api-key:")) {
                    String keyValue = header.substring(10).trim();
                    tokens.put("X-API-Key", keyValue);
                }
                else if (lower.startsWith("x-access-token:")) {
                    String tokenValue = header.substring(15).trim();
                    tokens.put("X-Access-Token", tokenValue);
                }
                else if (lower.startsWith("x-csrf-token:")) {
                    String csrfValue = header.substring(13).trim();
                    tokens.put("X-CSRF-Token", csrfValue);
                }
            }

        } catch (Exception e) {
            stderr.println("[!] Token extraction failed: " + e.getMessage());
        }

        return tokens;
    }

    /**
     * Extension unload - cleanup
     */
    public void extensionUnloaded() {
        try {
            PrintWriter out = stdout != null ? stdout : new PrintWriter(System.out, true);
            PrintWriter err = stderr != null ? stderr : new PrintWriter(System.err, true);

            out.println("[*] AppSecHunter is unloading...");

            // Tell every running scan to stop at its next check. Unloading used to stop only the ambient
            // hunter; campaign threads kept sending requests after the extension was gone.
            burp.engine.RunControl.stopAll();

            unloading = true;
            // Stops the conversations' work and saves them; closing them afterwards would lose what is not saved.
            if (taskKeeper != null && chatPanel != null) taskKeeper.close(chatPanel.conversations());
            if (chatPanel != null) chatPanel.dispose();
            if (taskPanel != null) taskPanel.dispose();

            // Stop ambient hunter + triage worker
            if (backgroundHunter != null) {
                backgroundHunter.kill();
            }
            if (ambientCoordinator != null) {
                ambientCoordinator.stop();
            }

            // Save session data to Burp project
            if (databaseManager != null) {
                String sessionData = databaseManager.exportSessionData();
                callbacks.saveExtensionSetting("appsechunter_session_data", sessionData);
                out.println("[✓] Session data saved to Burp project");
            }
            
            // Close database
            if (databaseManager != null) {
                databaseManager.close();
                out.println("[✓] Database closed");
            }
            
            out.println("[✓] AppSecHunter unloaded successfully");
            out.println("[i] Created by Zahid Eroglu - Thank you for using!");
            
        } catch (Exception e) {
            if (stderr != null) {
                stderr.println("[✗] Error during unload: " + e.getMessage());
                e.printStackTrace(stderr);
            }
        }
    }
}
