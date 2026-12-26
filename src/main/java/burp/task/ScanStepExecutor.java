package burp.task;

import burp.Finding;
import burp.IHttpRequestResponse;
import burp.MultiSessionTester;
import burp.ScanManager;
import burp.engine.StageListener;
import burp.i18n.I18n;
import burp.scan.MethodPolicy;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * What each step of a task does, in terms of {@link ScanOps}.
 *
 * <p>The one decision made here is permission: whether a step may send state-changing requests is taken
 * from {@link TaskOptions#testEnvConsent} and nowhere else, and passed explicitly to every operation that
 * could send one. A task started read-only therefore stays read-only through every step.
 *
 * <p>A step never assumes the ones before it succeeded: what an earlier step should have left in the
 * {@link TaskContext} is recomputed or done without.
 *
 * @author Zahid Eroglu
 */
public final class ScanStepExecutor implements StepExecutor {

    private final ScanOps ops;

    public ScanStepExecutor(ScanOps ops) {
        if (ops == null) throw new IllegalArgumentException("ops is required");
        this.ops = ops;
    }

    @Override
    public StepOutcome execute(TaskStep step, TaskContext ctx, StageListener l) throws Exception {
        final boolean allowWrites = ctx.options.testEnvConsent;
        switch (step) {
            case PREPARE:   return prepare(ctx, l);
            case CRAWL:     return crawl(ctx, l);
            case SURFACE:   return surface(ctx, l);
            case MATRIX:    return matrix(ctx, allowWrites, l);
            case ACCESS:    return access(ctx, allowWrites, l);
            case HEURISTIC: return heuristic(ctx, allowWrites, l);
            case AGENT:     return agent(ctx, allowWrites, l);
            default:        throw new IllegalStateException("unknown step " + step);
        }
    }

    private StepOutcome prepare(TaskContext ctx, StageListener l) {
        List<MultiSessionTester.UserSession> roles = ops.prepareIdentities(ctx.seed, l);
        ctx.roles = roles == null ? Collections.<MultiSessionTester.UserSession>emptyList() : roles;
        return StepOutcome.done(ctx.roles.isEmpty() ? I18n.t("task.sum.prepare.none")
                : I18n.t("task.sum.prepare", ctx.roles.size()), null);
    }

    private StepOutcome crawl(TaskContext ctx, StageListener l) {
        burp.recon.SessionCrawler.Outcome o = ops.crawl(ctx.seed, ctx.roles, l);
        if (o == null || o.requests == 0) return StepOutcome.done(I18n.t("task.sum.crawl.none"), null);
        String risky = o.skippedRisky > 0 ? " · " + I18n.t("task.sum.crawl.risky", o.skippedRisky) : "";
        return StepOutcome.done(I18n.t("task.sum.crawl", o.identities, o.requests, o.found.size(), o.scripts) + risky,
                null);
    }

    private StepOutcome surface(TaskContext ctx, StageListener l) {
        // JS first: the endpoints it verifies join the site map, so the target list below already has them.
        List<Finding> found = new ArrayList<>();
        String jsLine = null;
        try {
            ScanManager.JsOutcome js = ops.analyzeJavaScript(ctx.seed, l);
            if (js != null) {
                found.addAll(orEmpty(js.surfaced));
                jsLine = I18n.t("task.sum.js", js.scripts, js.newApiEndpoints, js.verified);
            }
        } catch (RuntimeException e) {
            // A broken script or parser bug must not cost the later steps their targets.
            l.siteLog(I18n.t("task.step.failed") + " (JS): " + e.getClass().getSimpleName());
        }
        // Stored before the fingerprint runs, so a failing probe does not cost the later steps their targets.
        ctx.targets = targets(ctx);
        if (!l.isAborted()) found.addAll(orEmpty(ops.probeAiFrameworks(ctx.seed, l)));
        String head = I18n.t("task.sum.surface", ctx.targets.size()) + (jsLine == null ? "" : " · " + jsLine);
        return StepOutcome.done(withFindings(head, found), found);
    }

    private StepOutcome matrix(TaskContext ctx, boolean allowWrites, StageListener l) {
        List<IHttpRequestResponse> targets = ctx.targets != null ? ctx.targets : (ctx.targets = targets(ctx));
        List<MultiSessionTester.UserSession> roles = ctx.roles != null ? ctx.roles
                : Collections.<MultiSessionTester.UserSession>emptyList();
        List<Finding> found = orEmpty(ops.authorizationMatrix(ctx.seed, targets, roles, allowWrites, l));
        // "+1": the matrix always includes the anonymous (no session) column.
        return StepOutcome.done(withFindings(I18n.t("task.sum.matrix", targets.size(), roles.size() + 1), found), found);
    }

    private StepOutcome access(TaskContext ctx, boolean allowWrites, StageListener l) {
        ScanManager.AccessOutcome out = ops.crossAccountAccess(ctx.seed, allowWrites, ctx.options.aiConfigured, l);
        if (out == null) return StepOutcome.failed(I18n.t("task.step.failed"));
        ctx.accessModel = out.model;
        List<Finding> found = orEmpty(out.surfaced);
        return StepOutcome.done(findingsLine(found), found);
    }

    private StepOutcome heuristic(TaskContext ctx, boolean allowWrites, StageListener l) {
        List<Finding> found = new ArrayList<>();
        final boolean readOnly = !allowWrites;
        // The single-request scan re-sends the captured request as it is. In a read-only task that is only
        // acceptable when the request is itself a read.
        String method = ops.methodOf(ctx.seed);
        if (!readOnly || MethodPolicy.isSafeRead(method)) {
            found.addAll(orEmpty(ops.heuristicRequestScan(ctx.seed, l)));
        } else {
            l.siteLog(I18n.t("task.heuristic.seedSkipped", method));
        }
        if (!l.isAborted()) found.addAll(orEmpty(ops.heuristicSiteScan(ctx.seed, readOnly, l)));
        return StepOutcome.done(findingsLine(found), found);
    }

    private StepOutcome agent(TaskContext ctx, boolean allowWrites, StageListener l) throws Exception {
        List<Finding> found = new ArrayList<>();
        int runs = 0, aiDown = 0;
        if (ctx.accessModel != null) {
            ScanManager.AgentOutcome o = ops.agentOverModel(ctx.seed, ctx.accessModel, allowWrites, l);
            if (o != null) { found.addAll(o.findings); runs += o.runs; aiDown += o.aiUnavailable; }
        } else {
            l.siteLog(I18n.t("task.agent.noModel"));
        }
        // With the heuristic layer on, the deterministic engine has already gone over every endpoint; the
        // endpoint-by-endpoint agent hunt is the alternative to it, not an addition (same as before).
        if (ctx.options.heuristicEnabled) {
            l.siteLog(I18n.t("task.agent.noSiteHunt"));
        } else if (!l.isAborted()) {
            ScanManager.AgentOutcome o = ops.agentSiteHunt(ctx.seed, l);
            if (o != null) { found.addAll(o.findings); runs += o.runs; aiDown += o.aiUnavailable; }
        }
        // "No findings" would be untrue when the agent never got an answer from its model: say that instead.
        if (runs > 0 && aiDown >= runs) return StepOutcome.failed(I18n.t("task.agent.aiDown"));
        String line = findingsLine(found);
        if (aiDown > 0) line += " · " + I18n.t("task.agent.aiPartial", aiDown, runs);
        return StepOutcome.done(line, found);
    }

    // ------------------------------------------------------------------ helpers

    private List<IHttpRequestResponse> targets(TaskContext ctx) {
        List<IHttpRequestResponse> t = ops.selectTargets(ctx.seed);
        return t == null ? Collections.<IHttpRequestResponse>emptyList() : t;
    }

    private static <T> List<T> orEmpty(List<T> list) {
        return list == null ? Collections.<T>emptyList() : list;
    }

    /** "2 confirmed · 1 to review", or "no findings". */
    static String findingsLine(List<Finding> found) {
        int confirmed = 0, review = 0;
        for (Finding f : found) {
            if (f == null || f.isFalsePositive()) continue;
            if (f.isForReview()) review++; else confirmed++;
        }
        return confirmed + review == 0 ? I18n.t("task.sum.none") : I18n.t("task.sum.findings", confirmed, review);
    }

    private static String withFindings(String head, List<Finding> found) {
        return found.isEmpty() ? head : head + " · " + findingsLine(found);
    }
}
