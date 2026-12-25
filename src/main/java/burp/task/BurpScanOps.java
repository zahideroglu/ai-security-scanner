package burp.task;

import burp.Finding;
import burp.IExtensionHelpers;
import burp.IHttpRequestResponse;
import burp.MultiSessionTester;
import burp.ScanManager;
import burp.authz.AccessModel;
import burp.authz.AuthMatrixPanel;
import burp.engine.StageListener;

import java.util.List;

/**
 * {@link ScanOps} on the real engines. No decisions here — it only forwards to {@link ScanManager}.
 *
 * @author Zahid Eroglu
 */
public final class BurpScanOps implements ScanOps {

    private final ScanManager scans;
    private final IExtensionHelpers helpers;
    private final MultiSessionTester sessions;
    private final AuthMatrixPanel matrixPanel; // may be null

    public BurpScanOps(ScanManager scans, IExtensionHelpers helpers, MultiSessionTester sessions,
                       AuthMatrixPanel matrixPanel) {
        this.scans = scans;
        this.helpers = helpers;
        this.sessions = sessions;
        this.matrixPanel = matrixPanel;
    }

    @Override public String methodOf(IHttpRequestResponse request) {
        try {
            String m = helpers.analyzeRequest(request).getMethod();
            return m == null ? "" : m;
        } catch (Exception e) {
            return "";
        }
    }

    @Override public List<MultiSessionTester.UserSession> prepareIdentities(IHttpRequestResponse seed, StageListener l) {
        return scans.prepareIdentities(seed, sessions, matrixPanel, l);
    }

    @Override public List<IHttpRequestResponse> selectTargets(IHttpRequestResponse seed) {
        return scans.selectSiteTargets(seed, "both");
    }

    @Override public burp.recon.SessionCrawler.Outcome crawl(IHttpRequestResponse seed,
                                                             List<MultiSessionTester.UserSession> roles,
                                                             StageListener l) {
        return scans.crawlBlocking(seed, roles, sessions, l);
    }

    @Override public ScanManager.JsOutcome analyzeJavaScript(IHttpRequestResponse seed, StageListener l) {
        return scans.analyzeJavaScriptBlocking(seed, l);
    }

    @Override public List<Finding> probeAiFrameworks(IHttpRequestResponse seed, StageListener l) {
        return scans.probeAiFrameworks(seed, l);
    }

    @Override public List<Finding> authorizationMatrix(IHttpRequestResponse seed, List<IHttpRequestResponse> targets,
                                                       List<MultiSessionTester.UserSession> roles,
                                                       boolean allowWrites, StageListener l) {
        return scans.executeMatrix(seed, targets, roles, allowWrites, sessions, matrixPanel, l);
    }

    @Override public ScanManager.AccessOutcome crossAccountAccess(IHttpRequestResponse seed, boolean allowWrites,
                                                                  boolean aiAvailable, StageListener l) {
        // The agent pass is its own step, so it is not folded in here.
        return scans.scenarioAccessBlocking(seed, allowWrites, sessions, l, aiAvailable, aiAvailable, false);
    }

    @Override public List<Finding> heuristicRequestScan(IHttpRequestResponse seed, StageListener l) {
        return scans.activeScanBlocking(seed, l);
    }

    @Override public List<Finding> heuristicSiteScan(IHttpRequestResponse seed, boolean readOnly, StageListener l) {
        return scans.targetsScanBlocking(seed, l, "both", null, readOnly);
    }

    @Override public ScanManager.AgentOutcome agentOverModel(IHttpRequestResponse seed, AccessModel model,
                                                             boolean allowWrites, StageListener l) {
        return scans.runAgentPentestOverModel(seed, model, sessions, allowWrites, l);
    }

    @Override public ScanManager.AgentOutcome agentSiteHunt(IHttpRequestResponse seed, StageListener l) throws Exception {
        return scans.siteHuntBlocking(seed, "both", l);
    }
}
