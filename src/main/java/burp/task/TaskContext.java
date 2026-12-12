package burp.task;

import burp.IHttpRequestResponse;
import burp.MultiSessionTester;
import burp.authz.AccessModel;

import java.util.List;

/**
 * What the steps of one task share. Earlier steps leave their results here so later ones reuse them instead
 * of asking the target again (the campaigns used to each rebuild identities and the endpoint list).
 *
 * <p>Written only by the task's single worker thread, one step at a time; the fields are volatile so an
 * observer on another thread reads a consistent reference. Any of the shared results may be null when the
 * step that produces it failed or was skipped — a later step must cope.
 *
 * @author Zahid Eroglu
 */
public final class TaskContext {

    /** The request the task was started from (defines the target host). */
    public final IHttpRequestResponse seed;
    public final TaskOptions options;

    /** One usable identity per role (PREPARE). */
    public volatile List<MultiSessionTester.UserSession> roles;
    /** The host's endpoints to test (SURFACE). */
    public volatile List<IHttpRequestResponse> targets;
    /** Who owns which object (ACCESS). */
    public volatile AccessModel accessModel;

    public TaskContext(IHttpRequestResponse seed, TaskOptions options) {
        this.seed = seed;
        this.options = options == null ? TaskOptions.readOnly() : options;
    }
}
