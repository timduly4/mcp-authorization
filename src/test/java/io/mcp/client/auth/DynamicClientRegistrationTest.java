package io.mcp.client.auth;

import io.mcp.client.model.ClientCredentials;
import okhttp3.OkHttpClient;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for DynamicClientRegistration.
 */
public class DynamicClientRegistrationTest {

    private MockWebServer mockWebServer;
    private DynamicClientRegistration clientRegistration;
    private String registrationEndpoint;

    @BeforeEach
    public void setUp() throws IOException {
        mockWebServer = new MockWebServer();
        mockWebServer.start();
        registrationEndpoint = mockWebServer.url("/oauth/register").toString();

        OkHttpClient httpClient = new OkHttpClient();
        clientRegistration = new DynamicClientRegistration(httpClient);
    }

    @AfterEach
    public void tearDown() throws IOException {
        mockWebServer.shutdown();
    }

    @Test
    public void testRegisterClientSuccess() throws Exception {
        String jsonResponse = """
                {
                    "client_id": "client_abc123",
                    "client_secret": "secret_xyz789",
                    "registration_access_token": "token_reg123",
                    "registration_client_uri": "http://localhost/client/client_abc123",
                    "client_name": "Test Client",
                    "redirect_uris": ["http://localhost:8080/callback"],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "client_secret_basic"
                }
                """;

        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(201)
                .setHeader("Content-Type", "application/json")
                .setBody(jsonResponse));

        ClientCredentials credentials = clientRegistration.register(
                registrationEndpoint,
                "Test Client",
                "http://localhost:8080/callback"
        );

        assertNotNull(credentials);
        assertEquals("client_abc123", credentials.getClientId());
        assertTrue(credentials.getClientSecret().isPresent());
        assertEquals("secret_xyz789", credentials.getClientSecret().get());
        assertTrue(credentials.getRegistrationAccessToken().isPresent());
        assertEquals("token_reg123", credentials.getRegistrationAccessToken().get());
        assertTrue(credentials.getRegistrationClientUri().isPresent());
        assertEquals("http://localhost/client/client_abc123", credentials.getRegistrationClientUri().get());

        // Verify the request
        RecordedRequest request = mockWebServer.takeRequest();
        assertEquals("POST", request.getMethod());
        assertEquals("/oauth/register", request.getPath());
        assertEquals("application/json", request.getHeader("Accept"));
        assertTrue(request.getHeader("Content-Type").contains("application/json"));

        // Verify request body contains required fields
        String requestBody = request.getBody().readUtf8();
        assertTrue(requestBody.contains("\"client_name\":\"Test Client\""));
        assertTrue(requestBody.contains("\"redirect_uris\":[\"http://localhost:8080/callback\"]"));
        assertTrue(requestBody.contains("\"grant_types\":[\"authorization_code\",\"refresh_token\"]"));
        assertTrue(requestBody.contains("\"response_types\":[\"code\"]"));
        assertTrue(requestBody.contains("\"token_endpoint_auth_method\":\"client_secret_basic\""));
        assertTrue(requestBody.contains("\"application_type\":\"native\""));
    }

    @Test
    public void testRegisterClientWithMultipleRedirectUris() throws Exception {
        String jsonResponse = """
                {
                    "client_id": "client_multi123",
                    "client_secret": "secret_multi789",
                    "redirect_uris": [
                        "http://localhost:8080/callback",
                        "http://localhost:9090/callback",
                        "https://app.example.com/oauth/callback"
                    ]
                }
                """;

        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(201)
                .setHeader("Content-Type", "application/json")
                .setBody(jsonResponse));

        ClientCredentials credentials = clientRegistration.register(
                registrationEndpoint,
                "Multi-Redirect Client",
                "http://localhost:8080/callback",
                "http://localhost:9090/callback",
                "https://app.example.com/oauth/callback"
        );

        assertNotNull(credentials);
        assertEquals("client_multi123", credentials.getClientId());

        // Verify request contains all redirect URIs
        RecordedRequest request = mockWebServer.takeRequest();
        String requestBody = request.getBody().readUtf8();
        assertTrue(requestBody.contains("http://localhost:8080/callback"));
        assertTrue(requestBody.contains("http://localhost:9090/callback"));
        assertTrue(requestBody.contains("https://app.example.com/oauth/callback"));
    }

    @Test
    public void testRegisterPublicClientWithoutSecret() throws Exception {
        // Some servers may not return client_secret for public clients
        String jsonResponse = """
                {
                    "client_id": "public_client_123",
                    "redirect_uris": ["http://localhost:8080/callback"]
                }
                """;

        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(201)
                .setHeader("Content-Type", "application/json")
                .setBody(jsonResponse));

        ClientCredentials credentials = clientRegistration.register(
                registrationEndpoint,
                "Public Client",
                "http://localhost:8080/callback"
        );

        assertNotNull(credentials);
        assertEquals("public_client_123", credentials.getClientId());
        assertFalse(credentials.getClientSecret().isPresent(),
                "Public client should not have client_secret");
    }

    @Test
    public void testRegisterWithOptionalFieldsMissing() throws Exception {
        // Minimal response with only required fields
        String jsonResponse = """
                {
                    "client_id": "minimal_client_123"
                }
                """;

        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(201)
                .setHeader("Content-Type", "application/json")
                .setBody(jsonResponse));

        ClientCredentials credentials = clientRegistration.register(
                registrationEndpoint,
                "Minimal Client",
                "http://localhost:8080/callback"
        );

        assertNotNull(credentials);
        assertEquals("minimal_client_123", credentials.getClientId());
        assertFalse(credentials.getClientSecret().isPresent());
        assertFalse(credentials.getRegistrationAccessToken().isPresent());
        assertFalse(credentials.getRegistrationClientUri().isPresent());
    }

    @Test
    public void testRegisterFailureInvalidRequest() {
        String errorResponse = """
                {
                    "error": "invalid_client_metadata",
                    "error_description": "redirect_uris is required"
                }
                """;

        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(400)
                .setHeader("Content-Type", "application/json")
                .setBody(errorResponse));

        IOException exception = assertThrows(IOException.class, () -> {
            clientRegistration.register(
                    registrationEndpoint,
                    "Bad Client"
                    // Missing redirect URIs
            );
        });

        assertTrue(exception.getMessage().contains("Client registration failed"));
        assertTrue(exception.getMessage().contains("400"));
    }

    @Test
    public void testRegisterFailureUnauthorized() {
        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(401)
                .setBody("Unauthorized"));

        IOException exception = assertThrows(IOException.class, () -> {
            clientRegistration.register(
                    registrationEndpoint,
                    "Unauthorized Client",
                    "http://localhost:8080/callback"
            );
        });

        assertTrue(exception.getMessage().contains("401"));
    }

    @Test
    public void testRegisterFailureServerError() {
        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(500)
                .setBody("Internal Server Error"));

        IOException exception = assertThrows(IOException.class, () -> {
            clientRegistration.register(
                    registrationEndpoint,
                    "Server Error Client",
                    "http://localhost:8080/callback"
            );
        });

        assertTrue(exception.getMessage().contains("500"));
    }

    @Test
    public void testRegisterWithLongClientName() throws Exception {
        String longClientName = "Very Long Client Name ".repeat(10);

        String jsonResponse = """
                {
                    "client_id": "long_name_client_123",
                    "client_secret": "secret_123"
                }
                """;

        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(201)
                .setHeader("Content-Type", "application/json")
                .setBody(jsonResponse));

        ClientCredentials credentials = clientRegistration.register(
                registrationEndpoint,
                longClientName,
                "http://localhost:8080/callback"
        );

        assertNotNull(credentials);

        // Verify long name is in request
        RecordedRequest request = mockWebServer.takeRequest();
        String requestBody = request.getBody().readUtf8();
        assertTrue(requestBody.contains("Very Long Client Name"));
    }

    @Test
    public void testRegisterWithSpecialCharactersInClientName() throws Exception {
        String specialName = "Test Client (v2.0) - André's App!";

        String jsonResponse = """
                {
                    "client_id": "special_char_client_123",
                    "client_secret": "secret_123"
                }
                """;

        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(201)
                .setHeader("Content-Type", "application/json")
                .setBody(jsonResponse));

        ClientCredentials credentials = clientRegistration.register(
                registrationEndpoint,
                specialName,
                "http://localhost:8080/callback"
        );

        assertNotNull(credentials);
        assertEquals("special_char_client_123", credentials.getClientId());
    }
}
