package burp.engine;

/**
 * Asks the tester whether the agent may send one request. Implemented by the Burp UI; when no approver is
 * set (for example a background run nobody is watching), a request that needs approval is not sent.
 */
public interface AgentApprover {

    /** The tester's answer. */
    enum Answer {
        /** Send this request. */
        ONCE,
        /** Send this one and every later request of the same run without asking. */
        ALL_THIS_RUN,
        /** Do not send this request; the agent is told and carries on. */
        DENY,
        /** Do not send it and stop the run. */
        STOP
    }

    /** One request waiting for the tester. */
    final class Request {
        /** Identifies the run (its view); "send all" answers are remembered per run. */
        public final Object runKey;
        public final String tool;
        public final String method;
        public final String host;
        public final String target;
        public final String description;
        public final boolean readOnly;
        public final byte[] request;

        public Request(Object runKey, String tool, String method, String host, String target,
                       String description, boolean readOnly, byte[] request) {
            this.runKey = runKey;
            this.tool = tool;
            this.method = method;
            this.host = host;
            this.target = target;
            this.description = description;
            this.readOnly = readOnly;
            this.request = request;
        }
    }

    /** Blocks until the tester answers. Called on an agent worker thread, never on the Swing thread. */
    Answer ask(Request request);
}
