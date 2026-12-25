package burp.task;

import burp.Finding;
import burp.IHttpRequestResponse;
import burp.MultiSessionTester;
import burp.ScanManager;
import burp.authz.AccessModel;
import burp.engine.StageListener;

import java.util.List;

/**
 * The scanning operations a task step can call. Each runs on the calling thread and returns when it is done.
 *
 * <p>This is the seam between "which step calls what, with which permission" ({@link ScanStepExecutor},
 * tested with a recording fake) and the engines themselves ({@link BurpScanOps} → {@link ScanManager}).
 * Every operation that can send a write takes the permission as an explicit argument, so a read-only task
 * is checkable at this boundary.
 *
 * @author Zahid Eroglu
 */
public interface ScanOps {

    /** HTTP method of a captured request ("" when it cannot be read). */
    String methodOf(IHttpRequestResponse request);

    /** Sign in with the login profiles and return one usable identity per role. */
    List<MultiSessionTester.UserSession> prepareIdentities(IHttpRequestResponse seed, StageListener l);

    /** The host's endpoints worth testing, from the site map and the proxy history. Sends nothing. */
    List<IHttpRequestResponse> selectTargets(IHttpRequestResponse seed);

    /** Read-only crawl of the target once per identity; what it reaches joins the site map. Null: not run. */
    default burp.recon.SessionCrawler.Outcome crawl(IHttpRequestResponse seed,
                                                    List<MultiSessionTester.UserSession> roles, StageListener l) {
        return null;
    }

    /**
     * JS analysis: reads the captured scripts, then at most a few source-map GETs and read-only GETs for API
     * endpoints the code references; the ones that exist join the site map, so {@link #selectTargets} sees them.
     */
    ScanManager.JsOutcome analyzeJavaScript(IHttpRequestResponse seed, StageListener l);

    /** AI-application framework fingerprint: plain GETs, once per host. */
    List<Finding> probeAiFrameworks(IHttpRequestResponse seed, StageListener l);

    /** Role × endpoint matrix. {@code allowWrites=false} replays safe reads only. */
    List<Finding> authorizationMatrix(IHttpRequestResponse seed, List<IHttpRequestResponse> targets,
                                      List<MultiSessionTester.UserSession> roles, boolean allowWrites,
                                      StageListener l);

    /**
     * Ownership model, then cross-owner BOLA and chained BOLA (deterministic proof).
     *
     * @param aiAvailable an AI model is configured: also run the single-identity IDOR sweep, whose
     *                    candidates are reported only once the model confirms them, and let the model
     *                    propose endpoints (the latter still only when content discovery is enabled)
     */
    ScanManager.AccessOutcome crossAccountAccess(IHttpRequestResponse seed, boolean allowWrites,
                                                 boolean aiAvailable, StageListener l);

    /** Deterministic module engine on the one captured request. Re-sends it, whatever its method. */
    List<Finding> heuristicRequestScan(IHttpRequestResponse seed, StageListener l);

    /** Deterministic module engine over the host. {@code readOnly=true} skips every non-read endpoint. */
    List<Finding> heuristicSiteScan(IHttpRequestResponse seed, boolean readOnly, StageListener l);

    /** The AI agent over an already-built ownership model. */
    ScanManager.AgentOutcome agentOverModel(IHttpRequestResponse seed, AccessModel model, boolean allowWrites,
                                            StageListener l);

    /** The AI agent endpoint by endpoint. Always read-only. */
    ScanManager.AgentOutcome agentSiteHunt(IHttpRequestResponse seed, StageListener l) throws Exception;
}
