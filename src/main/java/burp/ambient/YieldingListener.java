package burp.ambient;

import burp.engine.DetectionStage;
import burp.engine.StageListener;
import burp.engine.StageResult;

import java.util.function.BooleanSupplier;

/**
 * The listener an in-flight background hunt polls for Stop. It also reports "stopped" while the hunter is
 * asked to wait, so a pause takes effect between two requests of the hunt rather than after the whole
 * endpoint — several playbooks of up to 20 agent steps each, i.e. minutes of AI calls and traffic that the
 * pause was meant to hold back. Every other call goes to the run view unchanged.
 *
 * <p>Every method of {@link StageListener} is forwarded explicitly (a test checks none is left out): a default
 * method that was not forwarded would silently drop that progress from the run view.
 */
final class YieldingListener implements StageListener {

    private final StageListener delegate; // may be null: a hunter without a run view
    private final BooleanSupplier waiting;
    private volatile boolean yielded;

    YieldingListener(StageListener delegate, BooleanSupplier waiting) {
        this.delegate = delegate;
        this.waiting = waiting;
    }

    /** True once the hunt was told to stop because the hunter is waiting (not because the user stopped it). */
    boolean yielded() { return yielded; }

    @Override public boolean isAborted() {
        if (delegate != null && delegate.isAborted()) return true;
        if (waiting.getAsBoolean()) {
            yielded = true;
            return true;
        }
        return false;
    }

    @Override public void onStageStart(DetectionStage stage) {
        if (delegate != null) delegate.onStageStart(stage);
    }

    @Override public void onStageProgress(DetectionStage stage, String message) {
        if (delegate != null) delegate.onStageProgress(stage, message);
    }

    @Override public void onStageComplete(DetectionStage stage, StageResult result) {
        if (delegate != null) delegate.onStageComplete(stage, result);
    }

    @Override public void onTestStarted(String description, String location, String target, String payload) {
        if (delegate != null) delegate.onTestStarted(description, location, target, payload);
    }

    @Override public void onTestFinished(String status) {
        if (delegate != null) delegate.onTestFinished(status);
    }

    @Override public int onTestStarted2(String description, String location, String target, String payload) {
        return delegate != null ? delegate.onTestStarted2(description, location, target, payload) : -1;
    }

    @Override public void onTestFinished2(int rowId, String status) {
        if (delegate != null) delegate.onTestFinished2(rowId, status);
    }

    @Override public void onTestResult(int rowId, byte[] rawRequest, byte[] rawResponse) {
        if (delegate != null) delegate.onTestResult(rowId, rawRequest, rawResponse);
    }

    @Override public void prepareSiteScan(String title, int total) {
        if (delegate != null) delegate.prepareSiteScan(title, total);
    }

    @Override public void siteLog(String line) {
        if (delegate != null) delegate.siteLog(line);
    }

    @Override public void siteStatus(String status) {
        if (delegate != null) delegate.siteStatus(status);
    }

    @Override public void siteDone(int findings, boolean abortedEarly) {
        if (delegate != null) delegate.siteDone(findings, abortedEarly);
    }
}
