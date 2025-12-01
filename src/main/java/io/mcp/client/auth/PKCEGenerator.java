package io.mcp.client.auth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Generates PKCE (Proof Key for Code Exchange) parameters for OAuth 2.1.
 * Implements RFC 7636 with S256 challenge method.
 */
public class PKCEGenerator {
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final int CODE_VERIFIER_LENGTH = 128;

    /**
     * PKCE parameters container.
     */
    public static class PKCEParams {
        private final String codeVerifier;
        private final String codeChallenge;
        private final String codeChallengeMethod;

        public PKCEParams(String codeVerifier, String codeChallenge, String codeChallengeMethod) {
            this.codeVerifier = codeVerifier;
            this.codeChallenge = codeChallenge;
            this.codeChallengeMethod = codeChallengeMethod;
        }

        public String getCodeVerifier() {
            return codeVerifier;
        }

        public String getCodeChallenge() {
            return codeChallenge;
        }

        public String getCodeChallengeMethod() {
            return codeChallengeMethod;
        }
    }

    /**
     * Generates PKCE parameters using S256 method.
     *
     * @return PKCEParams containing code_verifier, code_challenge, and code_challenge_method
     */
    public static PKCEParams generate() {
        String codeVerifier = generateCodeVerifier();
        String codeChallenge = generateCodeChallenge(codeVerifier);
        return new PKCEParams(codeVerifier, codeChallenge, "S256");
    }

    /**
     * Generates a cryptographically random code verifier.
     * Length: 128 characters (43-128 per RFC 7636).
     *
     * @return Base64URL-encoded random string
     */
    private static String generateCodeVerifier() {
        byte[] randomBytes = new byte[96]; // 96 bytes = 128 chars in base64url
        SECURE_RANDOM.nextBytes(randomBytes);
        return base64UrlEncode(randomBytes);
    }

    /**
     * Generates code challenge from code verifier using S256 method.
     * code_challenge = BASE64URL(SHA256(ASCII(code_verifier)))
     *
     * @param codeVerifier the code verifier
     * @return Base64URL-encoded SHA-256 hash
     */
    private static String generateCodeChallenge(String codeVerifier) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(codeVerifier.getBytes(StandardCharsets.US_ASCII));
            return base64UrlEncode(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 algorithm not available", e);
        }
    }

    /**
     * Base64URL encoding without padding (per RFC 7636).
     *
     * @param data bytes to encode
     * @return Base64URL-encoded string
     */
    private static String base64UrlEncode(byte[] data) {
        return Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(data);
    }
}
