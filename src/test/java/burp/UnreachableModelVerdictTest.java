package burp;

import org.junit.jupiter.api.Test;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Method;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyDouble;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * With an incomplete AI setup the model is still asked about each candidate. When it cannot answer, a candidate
 * without a deterministic proof goes to "To review", and one with such a proof keeps its verdict. Synthetic.
 */
class UnreachableModelVerdictTest {

    private final AiApiClient client = mock(AiApiClient.class);
    private final Settings settings = Settings.getDefaults();

    private ScanManager manager() throws Exception {
        when(client.chatCompletion(anyList(), anyDouble(), anyInt()))
                .thenThrow(new Exception("API returned 401: missing key"));
        PrintWriter sink = new PrintWriter(new StringWriter());
        return new ScanManager(mock(IBurpExtenderCallbacks.class), mock(IExtensionHelpers.class), client,
                null, null, settings, sink, sink);
    }

    private static Finding finding(String type, String severity) {
        Finding f = new Finding(type, severity, 0.95, "d", "https://shop.test/api/orders/41", "e", "", "");
        f.setHttpResponse("{\"customerNo\":\"C-2002\",\"email\":\"bob@shop.test\"}");
        return f;
    }

    private void judge(Finding f) throws Exception {
        Method m = ScanManager.class.getDeclaredMethod("aiJudge", Finding.class, IHttpRequestResponse.class);
        m.setAccessible(true);
        m.invoke(manager(), f, null);
    }

    private void judgeMatrixViolation(Finding f) throws Exception {
        Method m = ScanManager.class.getDeclaredMethod("aiJudgeUnauthorizedResponse", Finding.class,
                IHttpRequestResponse.class, String.class);
        m.setAccessible(true);
        m.invoke(manager(), f, null, null);
    }

    private void assertAskedAndLeftForReview(Finding f) throws Exception {
        verify(client, atLeastOnce()).chatCompletion(anyList(), anyDouble(), anyInt());
        assertEquals(Finding.OracleVerdict.INCONCLUSIVE, f.getOracleVerdict());
        assertTrue(f.isNeedsReview());
        assertTrue(f.isForReview(), "must be listed under review, not confirmed");
        assertFalse(f.isFalsePositive(), "an unreachable model refutes nothing");
        assertTrue(f.getConfidence() < 0.5);
    }

    @Test
    void aHighCandidateWithoutProofGoesToReview() throws Exception {
        Finding f = finding("SQL Injection", "High");
        judge(f);
        assertAskedAndLeftForReview(f);
    }

    @Test
    void aMediumCandidateWithoutProofGoesToReview() throws Exception {
        Finding f = finding("Open Redirect", "Medium");
        judge(f);
        assertAskedAndLeftForReview(f);
    }

    @Test
    void anAccessControlCandidateWithoutProofGoesToReview() throws Exception {
        Finding f = finding("IDOR", "High");
        judge(f);
        assertAskedAndLeftForReview(f);
    }

    @Test
    void aMatrixViolationWithoutProofGoesToReview() throws Exception {
        Finding f = finding("Broken Access Control", "High");
        judgeMatrixViolation(f);
        assertAskedAndLeftForReview(f);
    }

    @Test
    void aMissingUrlDoesNotSkipTheModelAndLeaveTheCandidateLookingConfirmed() throws Exception {
        settings.setApiUrl("");
        Finding f = finding("SQL Injection", "High");
        judge(f);
        assertAskedAndLeftForReview(f);
    }

    @Test
    void aDeterministicallyProvenFindingIsNotDowngraded() throws Exception {
        Finding f = finding("IDOR", "High");
        f.setOracleVerdict(Finding.OracleVerdict.CONFIRMED);
        f.markDeterministicProof();
        judge(f);
        verify(client, atLeastOnce()).chatCompletion(anyList(), anyDouble(), anyInt());
        assertEquals(Finding.OracleVerdict.CONFIRMED, f.getOracleVerdict());
        assertFalse(f.isForReview());
        assertEquals(0.95, f.getConfidence(), 0.0);
        assertEquals("High", f.getEffectiveSeverity());
    }
}
