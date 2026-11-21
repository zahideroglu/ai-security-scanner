package burp.engine;

/**
 * One place every long-running loop asks "should I stop?".
 *
 * <p>A run stops when its own view was stopped / closed ({@link StageListener#isAborted()}), or when the
 * whole extension is being unloaded ({@link #stopAll}). Before this, only some paths looked at the view at
 * all, the others could not be stopped, and unloading the extension left scan threads sending requests.
 *
 * @author Zahid Eroglu
 */
public final class RunControl {

    private RunControl() {}

    private static volatile boolean stopAll = false;

    /** Ask every running scan to stop at its next check (extension unload). */
    public static void stopAll() { stopAll = true; }

    public static boolean isStoppingAll() { return stopAll; }

    /** True when the run observed by {@code l} must stop now. */
    public static boolean stopped(StageListener l) {
        return stopAll || (l != null && l.isAborted());
    }
}
