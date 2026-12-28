package burp.chat;

import org.json.JSONObject;

/**
 * One tool the agent can call in a conversation.
 *
 * <p>A call has two halves. {@link #prepare} validates the arguments and builds EXACTLY what would be done
 * (for a request: the final bytes, already through the request guard and the scope check). The conversation
 * then decides from {@link Call#risk()} whether the user must be asked, shows {@link Call#preview()}, and only
 * then runs that same call. What was approved is therefore what is executed.
 */
public interface ChatTool {

    /** How the model names it: lower case, underscores. */
    String name();

    /** One or two lines for the system prompt: arguments and what comes back. */
    String usage();

    /** Validate and build the call. Throws {@link Refused} when it may not or cannot be done. */
    Call prepare(JSONObject args) throws Exception;

    /** What running a call can do to the target. */
    enum Risk {
        /** Reads what Burp already has. Sends nothing to the target. */
        NONE,
        /** Sends one read (GET/HEAD/OPTIONS). */
        READ,
        /** Starts work that sends many requests. */
        SCAN,
        /** Can change state on the target. */
        WRITE,
        /** Widens what the agent may reach (Burp's target scope). Always asked, one approval at a time. */
        SCOPE
    }

    interface Call {
        Risk risk();
        /** One line: what this call does ("GET /api/accounts/2"). */
        String title();
        /** Exactly what would be sent or done, for the approval card. May be empty. */
        String preview();
        /**
         * The address this goes to, for the plain-text log; empty: only the tool's name is logged. Never what the
         * model or the user wrote, nor who is signed in. The title can hold both, so it is not used for this.
         */
        default String logged() { return ""; }
        Result run(Progress progress) throws Exception;
    }

    /** What a running call can tell and ask the conversation. */
    interface Progress {
        boolean stopped();
        void note(String line);
    }

    /** The call may not or cannot be done; the message goes back to the model. */
    final class Refused extends Exception {
        public Refused(String message) { super(message); }
    }

    /** What a call gave back. */
    final class Result {
        /** What the model reads. */
        public final String forModel;
        /** One line for the user. */
        public final String summary;
        /** The handle later calls use for the exchange this produced ("r3"); null when there is none. */
        public final String id;
        /** The exchange, for "show details"; null when there is none. */
        public final byte[] request;
        public final byte[] response;
        /** Findings this call filed; never null. */
        public final java.util.List<burp.Finding> findings;

        /** A look-up that found nothing: many of these in a row mean the agent is guessing. */
        public final boolean fruitless;

        private Result(String forModel, String summary, String id, byte[] request, byte[] response,
                       java.util.List<burp.Finding> findings) {
            this(forModel, summary, id, request, response, findings, false);
        }

        private Result(String forModel, String summary, String id, byte[] request, byte[] response,
                       java.util.List<burp.Finding> findings, boolean fruitless) {
            this.fruitless = fruitless;
            this.forModel = forModel == null ? "" : forModel;
            this.summary = summary == null ? "" : summary;
            this.id = id;
            this.request = request;
            this.response = response;
            this.findings = findings == null ? java.util.Collections.<burp.Finding>emptyList() : findings;
        }

        public static Result text(String forModel, String summary) {
            return new Result(forModel, summary, null, null, null, null);
        }
        public static Result nothing(String forModel, String summary) {
            return new Result(forModel, summary, null, null, null, null, true);
        }
        /** A result without one exchange behind it (a comparison, a scan) that can still be cited as {@code id}. */
        public static Result named(String forModel, String summary, String id) {
            return new Result(forModel, summary, id, null, null, null);
        }
        public static Result exchange(String forModel, String summary, String id, byte[] request, byte[] response) {
            return new Result(forModel, summary, id, request, response, null);
        }
        public static Result filed(String forModel, String summary, String id, java.util.List<burp.Finding> findings) {
            return new Result(forModel, summary, id, null, null, findings);
        }
    }
}
