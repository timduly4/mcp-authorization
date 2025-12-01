package io.mcp.client;

import io.mcp.client.auth.PKCEGenerator;
import org.junit.jupiter.api.Test;

import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for MCP Client components.
 */
public class MCPClientTest {

    @Test
    public void testPKCEGeneration() {
        // Test PKCE parameter generation
        PKCEGenerator.PKCEParams pkce = PKCEGenerator.generate();

        assertNotNull(pkce.getCodeVerifier());
        assertNotNull(pkce.getCodeChallenge());
        assertEquals("S256", pkce.getCodeChallengeMethod());

        // Code verifier should be 128 characters (base64url encoded)
        assertEquals(128, pkce.getCodeVerifier().length());

        // Code challenge should be 43 characters (base64url encoded SHA-256)
        assertEquals(43, pkce.getCodeChallenge().length());

        // Verify base64url encoding (no padding, no special chars except - and _)
        assertTrue(pkce.getCodeVerifier().matches("[A-Za-z0-9_-]+"));
        assertTrue(pkce.getCodeChallenge().matches("[A-Za-z0-9_-]+"));
    }

    @Test
    public void testPKCEUniqueness() {
        // Each generation should produce unique values
        PKCEGenerator.PKCEParams pkce1 = PKCEGenerator.generate();
        PKCEGenerator.PKCEParams pkce2 = PKCEGenerator.generate();

        assertNotEquals(pkce1.getCodeVerifier(), pkce2.getCodeVerifier());
        assertNotEquals(pkce1.getCodeChallenge(), pkce2.getCodeChallenge());
    }

    @Test
    public void testMCPClientUriValidation() {
        // Valid URIs
        assertDoesNotThrow(() -> new MCPClient("https://mcp.example.com"));
        assertDoesNotThrow(() -> new MCPClient("https://mcp.example.com/mcp"));
        assertDoesNotThrow(() -> new MCPClient("https://mcp.example.com:8443"));

        // Invalid URIs - missing scheme
        Exception e1 = assertThrows(IllegalArgumentException.class,
                () -> new MCPClient("mcp.example.com"));
        assertTrue(e1.getMessage().contains("scheme"));

        // Invalid URIs - contains fragment
        Exception e2 = assertThrows(IllegalArgumentException.class,
                () -> new MCPClient("https://mcp.example.com#fragment"));
        assertTrue(e2.getMessage().contains("fragment"));
    }

    @Test
    public void testClientCredentialsToString() {
        // Test that toString doesn't leak client_secret
        io.mcp.client.model.ClientCredentials creds =
                new io.mcp.client.model.ClientCredentials(
                        "client123",
                        java.util.Optional.of("super-secret"),
                        java.util.Optional.of("token123"),
                        java.util.Optional.of("https://example.com/client")
                );

        String toString = creds.toString();
        assertFalse(toString.contains("super-secret"),
                "toString should not expose client_secret");
        assertTrue(toString.contains("***"),
                "toString should mask client_secret");
        assertTrue(toString.contains("client123"),
                "toString should include client_id");
    }

    @Test
    public void testClientCredentialsWithEmptyOptionals() {
        // Test public client without client_secret (Optional.empty())
        io.mcp.client.model.ClientCredentials publicClient =
                new io.mcp.client.model.ClientCredentials(
                        "public-client-123",
                        java.util.Optional.empty(),
                        java.util.Optional.empty(),
                        java.util.Optional.empty()
                );

        assertEquals("public-client-123", publicClient.getClientId());
        assertFalse(publicClient.getClientSecret().isPresent(),
                "Public client should not have client_secret");
        assertFalse(publicClient.getRegistrationAccessToken().isPresent());
        assertFalse(publicClient.getRegistrationClientUri().isPresent());

        String toString = publicClient.toString();
        assertTrue(toString.contains("none"),
                "toString should indicate missing optional fields");
        assertTrue(toString.contains("public-client-123"),
                "toString should include client_id");
    }

    @Test
    public void testTokenResponseModel() {
        io.mcp.client.model.TokenResponse token =
                new io.mcp.client.model.TokenResponse(
                        "access123",
                        "Bearer",
                        3600L,
                        "refresh123",
                        "read write"
                );

        assertEquals("access123", token.getAccessToken());
        assertEquals("Bearer", token.getTokenType());
        assertEquals(3600L, token.getExpiresIn());
        assertEquals("refresh123", token.getRefreshToken());
        assertEquals("read write", token.getScope());
    }
}
