package io.mcp.client.auth;

import io.mcp.client.model.TokenResponse;
import okhttp3.OkHttpClient;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for AuthorizationFlow.
 */
public class AuthorizationFlowTest {

    private MockWebServer mockWebServer;
    private AuthorizationFlow authorizationFlow;
    private String tokenEndpoint;

    @BeforeEach
    public void setUp() throws IOException {
        mockWebServer = new MockWebServer();
        mockWebServer.start();
        tokenEndpoint = mockWebServer.url("/oauth/token").toString();

        OkHttpClient httpClient = new OkHttpClient();
        authorizationFlow = new AuthorizationFlow(httpClient);
    }

    @AfterEach
    public void tearDown() throws IOException {
        mockWebServer.shutdown();
    }

    @Test
    public void testBuildAuthorizationUrl() {
        PKCEGenerator.PKCEParams pkceParams = PKCEGenerator.generate();

        String authUrl = authorizationFlow.buildAuthorizationUrl(
                "http://localhost:5001/oauth/authorize",
                "client_abc123",
                "http://localhost:8080/callback",
                "http://localhost:5001",
                pkceParams,
                "state_xyz789",
                "read write"
        );

        assertNotNull(authUrl);
        assertTrue(authUrl.startsWith("http://localhost:5001/oauth/authorize?"));
        assertTrue(authUrl.contains("response_type=code"));
        assertTrue(authUrl.contains("client_id=client_abc123"));
        assertTrue(authUrl.contains("redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Fcallback"));
        assertTrue(authUrl.contains("code_challenge=" + pkceParams.getCodeChallenge()));
        assertTrue(authUrl.contains("code_challenge_method=S256"));
        assertTrue(authUrl.contains("resource=http%3A%2F%2Flocalhost%3A5001"));
        assertTrue(authUrl.contains("state=state_xyz789"));
        assertTrue(authUrl.contains("scope=read+write"));
    }

    @Test
    public void testBuildAuthorizationUrlWithoutOptionalParams() {
        PKCEGenerator.PKCEParams pkceParams = PKCEGenerator.generate();

        String authUrl = authorizationFlow.buildAuthorizationUrl(
                "http://localhost:5001/oauth/authorize",
                "client_abc123",
                "http://localhost:8080/callback",
                "http://localhost:5001",
                pkceParams,
                null,  // No state
                null   // No scope
        );

        assertNotNull(authUrl);
        assertFalse(authUrl.contains("state="));
        assertFalse(authUrl.contains("scope="));
        // Required params should still be present
        assertTrue(authUrl.contains("code_challenge="));
        assertTrue(authUrl.contains("resource="));
    }

    @Test
    public void testBuildAuthorizationUrlEncodesSpecialCharacters() {
        PKCEGenerator.PKCEParams pkceParams = PKCEGenerator.generate();

        String authUrl = authorizationFlow.buildAuthorizationUrl(
                "http://localhost:5001/oauth/authorize",
                "client with spaces",
                "http://localhost:8080/callback?param=value",
                "http://localhost:5001/api",
                pkceParams,
                "state with spaces & symbols!",
                "read:user write:data"
        );

        // URL should be properly encoded
        assertTrue(authUrl.contains("client_id=client+with+spaces"));
        assertTrue(authUrl.contains("redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Fcallback%3Fparam%3Dvalue"));
        assertTrue(authUrl.contains("resource=http%3A%2F%2Flocalhost%3A5001%2Fapi"));
        assertTrue(authUrl.contains("state=state+with+spaces"));
    }

    @Test
    public void testExchangeCodeForTokenSuccess() throws Exception {
        String jsonResponse = """
                {
                    "access_token": "access_abc123",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "refresh_token": "refresh_xyz789",
                    "scope": "read write"
                }
                """;

        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(200)
                .setHeader("Content-Type", "application/json")
                .setBody(jsonResponse));

        PKCEGenerator.PKCEParams pkceParams = PKCEGenerator.generate();

        TokenResponse tokenResponse = authorizationFlow.exchangeCodeForToken(
                tokenEndpoint,
                "client_abc123",
                "client_secret_xyz",
                "auth_code_123",
                "http://localhost:8080/callback",
                "http://localhost:5001",
                pkceParams.getCodeVerifier()
        );

        assertNotNull(tokenResponse);
        assertEquals("access_abc123", tokenResponse.getAccessToken());
        assertEquals("Bearer", tokenResponse.getTokenType());
        assertEquals(3600L, tokenResponse.getExpiresIn());
        assertEquals("refresh_xyz789", tokenResponse.getRefreshToken());
        assertEquals("read write", tokenResponse.getScope());

        // Verify the request
        RecordedRequest request = mockWebServer.takeRequest();
        assertEquals("POST", request.getMethod());
        assertEquals("/oauth/token", request.getPath());
        assertEquals("application/json", request.getHeader("Accept"));

        // Verify Basic Auth header
        String authHeader = request.getHeader("Authorization");
        assertNotNull(authHeader);
        assertTrue(authHeader.startsWith("Basic "));

        // Verify request body
        String requestBody = request.getBody().readUtf8();
        assertTrue(requestBody.contains("grant_type=authorization_code"));
        assertTrue(requestBody.contains("code=auth_code_123"));
        assertTrue(requestBody.contains("redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Fcallback"));
        assertTrue(requestBody.contains("client_id=client_abc123"));
        assertTrue(requestBody.contains("code_verifier=" + pkceParams.getCodeVerifier()));
        assertTrue(requestBody.contains("resource=http%3A%2F%2Flocalhost%3A5001"));
    }

    @Test
    public void testExchangeCodeForTokenWithoutClientSecret() throws Exception {
        String jsonResponse = """
                {
                    "access_token": "access_public_123",
                    "token_type": "Bearer",
                    "expires_in": 3600
                }
                """;

        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(200)
                .setHeader("Content-Type", "application/json")
                .setBody(jsonResponse));

        PKCEGenerator.PKCEParams pkceParams = PKCEGenerator.generate();

        TokenResponse tokenResponse = authorizationFlow.exchangeCodeForToken(
                tokenEndpoint,
                "public_client_123",
                null,  // No client secret (public client)
                "auth_code_456",
                "http://localhost:8080/callback",
                "http://localhost:5001",
                pkceParams.getCodeVerifier()
        );

        assertNotNull(tokenResponse);
        assertEquals("access_public_123", tokenResponse.getAccessToken());

        // Verify no Basic Auth header is sent
        RecordedRequest request = mockWebServer.takeRequest();
        assertNull(request.getHeader("Authorization"),
                "Public client should not send Authorization header");
    }

    @Test
    public void testExchangeCodeForTokenMinimalResponse() throws Exception {
        // Minimal valid response (only access_token and token_type required)
        String jsonResponse = """
                {
                    "access_token": "access_minimal_123",
                    "token_type": "Bearer"
                }
                """;

        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(200)
                .setHeader("Content-Type", "application/json")
                .setBody(jsonResponse));

        PKCEGenerator.PKCEParams pkceParams = PKCEGenerator.generate();

        TokenResponse tokenResponse = authorizationFlow.exchangeCodeForToken(
                tokenEndpoint,
                "client_123",
                "secret_123",
                "auth_code_789",
                "http://localhost:8080/callback",
                "http://localhost:5001",
                pkceParams.getCodeVerifier()
        );

        assertNotNull(tokenResponse);
        assertEquals("access_minimal_123", tokenResponse.getAccessToken());
        assertEquals("Bearer", tokenResponse.getTokenType());
        assertNull(tokenResponse.getExpiresIn());
        assertNull(tokenResponse.getRefreshToken());
        assertNull(tokenResponse.getScope());
    }

    @Test
    public void testExchangeCodeForTokenInvalidGrant() {
        String errorResponse = """
                {
                    "error": "invalid_grant",
                    "error_description": "Authorization code has expired"
                }
                """;

        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(400)
                .setHeader("Content-Type", "application/json")
                .setBody(errorResponse));

        PKCEGenerator.PKCEParams pkceParams = PKCEGenerator.generate();

        IOException exception = assertThrows(IOException.class, () -> {
            authorizationFlow.exchangeCodeForToken(
                    tokenEndpoint,
                    "client_123",
                    "secret_123",
                    "expired_code",
                    "http://localhost:8080/callback",
                    "http://localhost:5001",
                    pkceParams.getCodeVerifier()
            );
        });

        assertTrue(exception.getMessage().contains("Token exchange failed"));
        assertTrue(exception.getMessage().contains("400"));
    }

    @Test
    public void testRefreshTokenSuccess() throws Exception {
        String jsonResponse = """
                {
                    "access_token": "access_refreshed_123",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "scope": "read write"
                }
                """;

        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(200)
                .setHeader("Content-Type", "application/json")
                .setBody(jsonResponse));

        TokenResponse tokenResponse = authorizationFlow.refreshToken(
                tokenEndpoint,
                "client_abc123",
                "client_secret_xyz",
                "refresh_token_456",
                "http://localhost:5001"
        );

        assertNotNull(tokenResponse);
        assertEquals("access_refreshed_123", tokenResponse.getAccessToken());
        assertEquals("Bearer", tokenResponse.getTokenType());
        assertEquals(3600L, tokenResponse.getExpiresIn());

        // Verify the request
        RecordedRequest request = mockWebServer.takeRequest();
        assertEquals("POST", request.getMethod());
        assertEquals("application/json", request.getHeader("Accept"));

        // Verify Basic Auth header
        assertNotNull(request.getHeader("Authorization"));

        // Verify request body
        String requestBody = request.getBody().readUtf8();
        assertTrue(requestBody.contains("grant_type=refresh_token"));
        assertTrue(requestBody.contains("refresh_token=refresh_token_456"));
        assertTrue(requestBody.contains("client_id=client_abc123"));
        assertTrue(requestBody.contains("resource=http%3A%2F%2Flocalhost%3A5001"));
    }

    @Test
    public void testRefreshTokenInvalidRefreshToken() {
        String errorResponse = """
                {
                    "error": "invalid_grant",
                    "error_description": "Refresh token is invalid or expired"
                }
                """;

        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(400)
                .setHeader("Content-Type", "application/json")
                .setBody(errorResponse));

        IOException exception = assertThrows(IOException.class, () -> {
            authorizationFlow.refreshToken(
                    tokenEndpoint,
                    "client_123",
                    "secret_123",
                    "invalid_refresh_token",
                    "http://localhost:5001"
            );
        });

        assertTrue(exception.getMessage().contains("Token refresh failed"));
        assertTrue(exception.getMessage().contains("400"));
    }

    @Test
    public void testRefreshTokenWithoutClientSecret() throws Exception {
        String jsonResponse = """
                {
                    "access_token": "access_refreshed_public_123",
                    "token_type": "Bearer",
                    "expires_in": 3600
                }
                """;

        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(200)
                .setHeader("Content-Type", "application/json")
                .setBody(jsonResponse));

        TokenResponse tokenResponse = authorizationFlow.refreshToken(
                tokenEndpoint,
                "public_client_123",
                null,  // No client secret
                "refresh_token_789",
                "http://localhost:5001"
        );

        assertNotNull(tokenResponse);

        // Verify no Basic Auth header is sent
        RecordedRequest request = mockWebServer.takeRequest();
        assertNull(request.getHeader("Authorization"),
                "Public client should not send Authorization header");
    }

    @Test
    public void testRefreshTokenServerError() {
        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(503)
                .setBody("Service Unavailable"));

        IOException exception = assertThrows(IOException.class, () -> {
            authorizationFlow.refreshToken(
                    tokenEndpoint,
                    "client_123",
                    "secret_123",
                    "refresh_token_123",
                    "http://localhost:5001"
            );
        });

        assertTrue(exception.getMessage().contains("503"));
    }
}
