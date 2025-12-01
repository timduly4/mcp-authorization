package io.mcp.client.auth;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for PKCEGenerator.
 */
public class PKCEGeneratorTest {

    @Test
    public void testGeneratePKCEParams() {
        PKCEGenerator.PKCEParams params = PKCEGenerator.generate();

        assertNotNull(params);
        assertNotNull(params.getCodeVerifier());
        assertNotNull(params.getCodeChallenge());
        assertEquals("S256", params.getCodeChallengeMethod());
    }

    @Test
    public void testCodeVerifierLength() {
        PKCEGenerator.PKCEParams params = PKCEGenerator.generate();

        // Code verifier should be 128 characters (base64url encoded from 96 bytes)
        assertEquals(128, params.getCodeVerifier().length(),
                "Code verifier should be 128 characters");
    }

    @Test
    public void testCodeChallengeLength() {
        PKCEGenerator.PKCEParams params = PKCEGenerator.generate();

        // Code challenge should be 43 characters (base64url encoded SHA-256 hash without padding)
        assertEquals(43, params.getCodeChallenge().length(),
                "Code challenge should be 43 characters");
    }

    @Test
    public void testBase64UrlEncoding() {
        PKCEGenerator.PKCEParams params = PKCEGenerator.generate();

        // Base64URL encoding should only contain [A-Za-z0-9_-] (no padding)
        String base64UrlPattern = "[A-Za-z0-9_-]+";
        assertTrue(params.getCodeVerifier().matches(base64UrlPattern),
                "Code verifier should use base64url encoding");
        assertTrue(params.getCodeChallenge().matches(base64UrlPattern),
                "Code challenge should use base64url encoding");

        // Should not contain padding or standard base64 characters
        assertFalse(params.getCodeVerifier().contains("="));
        assertFalse(params.getCodeVerifier().contains("+"));
        assertFalse(params.getCodeVerifier().contains("/"));
        assertFalse(params.getCodeChallenge().contains("="));
        assertFalse(params.getCodeChallenge().contains("+"));
        assertFalse(params.getCodeChallenge().contains("/"));
    }

    @Test
    public void testCodeChallengeIsHashOfVerifier() throws Exception {
        PKCEGenerator.PKCEParams params = PKCEGenerator.generate();

        // Manually compute SHA-256 hash of the code verifier
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hash = digest.digest(params.getCodeVerifier().getBytes(StandardCharsets.US_ASCII));
        String expectedChallenge = Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(hash);

        assertEquals(expectedChallenge, params.getCodeChallenge(),
                "Code challenge should be SHA-256 hash of code verifier");
    }

    @Test
    public void testUniqueness() {
        // Generate multiple PKCE params and ensure they're all unique
        Set<String> verifiers = new HashSet<>();
        Set<String> challenges = new HashSet<>();

        int iterations = 100;
        for (int i = 0; i < iterations; i++) {
            PKCEGenerator.PKCEParams params = PKCEGenerator.generate();
            verifiers.add(params.getCodeVerifier());
            challenges.add(params.getCodeChallenge());
        }

        assertEquals(iterations, verifiers.size(),
                "All code verifiers should be unique");
        assertEquals(iterations, challenges.size(),
                "All code challenges should be unique");
    }

    @Test
    public void testCodeChallengeMethodIsS256() {
        PKCEGenerator.PKCEParams params = PKCEGenerator.generate();

        assertEquals("S256", params.getCodeChallengeMethod(),
                "Code challenge method should be S256");
    }

    @Test
    public void testMultipleGenerationsAreIndependent() {
        PKCEGenerator.PKCEParams params1 = PKCEGenerator.generate();
        PKCEGenerator.PKCEParams params2 = PKCEGenerator.generate();

        assertNotEquals(params1.getCodeVerifier(), params2.getCodeVerifier(),
                "Multiple generations should produce different verifiers");
        assertNotEquals(params1.getCodeChallenge(), params2.getCodeChallenge(),
                "Multiple generations should produce different challenges");
    }

    @Test
    public void testVerifierMeetsRFC7636Requirements() {
        PKCEGenerator.PKCEParams params = PKCEGenerator.generate();

        // RFC 7636 requires verifier to be 43-128 characters
        int length = params.getCodeVerifier().length();
        assertTrue(length >= 43 && length <= 128,
                "Code verifier length should be between 43 and 128 characters (RFC 7636)");

        // Should only contain unreserved characters
        assertTrue(params.getCodeVerifier().matches("[A-Za-z0-9_-]+"),
                "Code verifier should only contain unreserved characters");
    }
}
