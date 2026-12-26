package burp.chat;

import burp.AiApiClient;

import java.util.List;

/** The model behind a conversation. Called on a worker thread; blocks until the reply is there. */
public interface ChatModel {

    /** The text the model answered. Any exception means "no answer" and is shown to the user. */
    String reply(List<AiApiClient.Message> transcript) throws Exception;

    /** The model is up but busy (HTTP 429): the same turn is asked again after a pause. */
    final class Busy extends Exception {
        public Busy(String message) { super(message); }
    }
}
