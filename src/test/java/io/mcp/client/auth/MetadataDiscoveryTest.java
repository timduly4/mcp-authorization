package io.mcp.client.auth;

import io.mcp.client.model.AuthorizationServerMetadata;
import io.mcp.client.model.ProtectedResourceMetadata;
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
 * Tests for MetadataDiscovery.
 */
public class MetadataDiscoveryTest {

    private MockWebServer mockWebServer;
    private MetadataDiscovery metadataDiscovery;
    private String baseUrl;

    @BeforeEach
    public void setUp() throws IOException {
        mockWebServer = new MockWebServer();
        mockWebServer.start();
        baseUrl = mockWebServer.url("").toString().replaceAll("/$", "");

        OkHttpClient httpClient = new OkHttpClient();
        metadataDiscovery = new MetadataDiscovery(httpClient);
    }

    @AfterEach
    public void tearDown() throws IOException {
        mockWebServer.shutdown();
    }

    @Test
    public void testDiscoverProtectedResource() throws Exception {
        // Mock protected resource metadata response
        String jsonResponse = """
                {
                    "resource": "http://localhost:5001",
                    "authorization_servers": ["http://localhost:5001"],
                    "bearer_methods_supported": ["header"],
                    "resource_signing_alg_values_supported": ["RS256"]
                }
                """;

        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(200)
                .setHeader("Content-Type", "application/json")
                .setBody(jsonResponse));

        ProtectedResourceMetadata metadata = metadataDiscovery.discoverProtectedResource(baseUrl);

        assertNotNull(metadata);
        assertEquals("http://localhost:5001", metadata.getResource());
        assertEquals(1, metadata.getAuthorizationServers().size());
        assertEquals("http://localhost:5001", metadata.getAuthorizationServers().get(0));

        // Verify the request
        RecordedRequest request = mockWebServer.takeRequest();
        assertEquals("GET", request.getMethod());
        assertTrue(request.getPath().contains("/.well-known/oauth-protected-resource"));
        assertEquals("application/json", request.getHeader("Accept"));
    }

    @Test
    public void testDiscoverProtectedResourceWithPath() throws Exception {
        String jsonResponse = """
                {
                    "resource": "http://localhost:5001/api",
                    "authorization_servers": ["http://localhost:5001"]
                }
                """;

        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(200)
                .setHeader("Content-Type", "application/json")
                .setBody(jsonResponse));

        String serverWithPath = baseUrl + "/api";
        ProtectedResourceMetadata metadata = metadataDiscovery.discoverProtectedResource(serverWithPath);

        assertNotNull(metadata);
        assertEquals("http://localhost:5001/api", metadata.getResource());
    }

    @Test
    public void testDiscoverProtectedResourceDefaultsToServerUri() throws Exception {
        // Response without explicit "resource" field
        String jsonResponse = """
                {
                    "authorization_servers": ["http://localhost:5001"]
                }
                """;

        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(200)
                .setHeader("Content-Type", "application/json")
                .setBody(jsonResponse));

        ProtectedResourceMetadata metadata = metadataDiscovery.discoverProtectedResource(baseUrl);

        assertEquals(baseUrl, metadata.getResource(),
                "Should default to server URI when resource field is missing");
    }

    @Test
    public void testDiscoverProtectedResourceMultipleAuthServers() throws Exception {
        String jsonResponse = """
                {
                    "resource": "http://localhost:5001",
                    "authorization_servers": [
                        "http://auth1.example.com",
                        "http://auth2.example.com",
                        "http://auth3.example.com"
                    ]
                }
                """;

        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(200)
                .setHeader("Content-Type", "application/json")
                .setBody(jsonResponse));

        ProtectedResourceMetadata metadata = metadataDiscovery.discoverProtectedResource(baseUrl);

        assertEquals(3, metadata.getAuthorizationServers().size());
        assertEquals("http://auth1.example.com", metadata.getAuthorizationServers().get(0));
        assertEquals("http://auth2.example.com", metadata.getAuthorizationServers().get(1));
        assertEquals("http://auth3.example.com", metadata.getAuthorizationServers().get(2));
    }

    @Test
    public void testDiscoverProtectedResourceNoAuthServers() {
        String jsonResponse = """
                {
                    "resource": "http://localhost:5001",
                    "authorization_servers": []
                }
                """;

        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(200)
                .setHeader("Content-Type", "application/json")
                .setBody(jsonResponse));

        IOException exception = assertThrows(IOException.class, () -> {
            metadataDiscovery.discoverProtectedResource(baseUrl);
        });

        assertTrue(exception.getMessage().contains("No authorization servers found"));
    }

    @Test
    public void testDiscoverProtectedResourceHttpError() {
        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(404)
                .setBody("Not found"));

        IOException exception = assertThrows(IOException.class, () -> {
            metadataDiscovery.discoverProtectedResource(baseUrl);
        });

        assertTrue(exception.getMessage().contains("Failed to discover protected resource metadata"));
    }

    @Test
    public void testDiscoverAuthorizationServer() throws Exception {
        String jsonResponse = """
                {
                    "issuer": "http://localhost:5001",
                    "authorization_endpoint": "http://localhost:5001/oauth/authorize",
                    "token_endpoint": "http://localhost:5001/oauth/token",
                    "registration_endpoint": "http://localhost:5001/oauth/register",
                    "grant_types_supported": ["authorization_code", "refresh_token"],
                    "response_types_supported": ["code"],
                    "code_challenge_methods_supported": ["S256"]
                }
                """;

        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(200)
                .setHeader("Content-Type", "application/json")
                .setBody(jsonResponse));

        AuthorizationServerMetadata metadata = metadataDiscovery.discoverAuthorizationServer(baseUrl);

        assertNotNull(metadata);
        assertEquals("http://localhost:5001", metadata.getIssuer());
        assertEquals("http://localhost:5001/oauth/authorize", metadata.getAuthorizationEndpoint());
        assertEquals("http://localhost:5001/oauth/token", metadata.getTokenEndpoint());
        assertEquals("http://localhost:5001/oauth/register", metadata.getRegistrationEndpoint());
        assertTrue(metadata.getGrantTypesSupported().contains("authorization_code"));
        assertTrue(metadata.getGrantTypesSupported().contains("refresh_token"));
        assertTrue(metadata.getResponseTypesSupported().contains("code"));
        assertTrue(metadata.getCodeChallengeMethodsSupported().contains("S256"));

        // Verify the request
        RecordedRequest request = mockWebServer.takeRequest();
        assertEquals("GET", request.getMethod());
        assertTrue(request.getPath().contains("/.well-known/oauth-authorization-server"));
        assertEquals("application/json", request.getHeader("Accept"));
    }

    @Test
    public void testDiscoverAuthorizationServerWithoutRegistrationEndpoint() throws Exception {
        String jsonResponse = """
                {
                    "issuer": "http://localhost:5001",
                    "authorization_endpoint": "http://localhost:5001/oauth/authorize",
                    "token_endpoint": "http://localhost:5001/oauth/token",
                    "grant_types_supported": ["authorization_code"],
                    "response_types_supported": ["code"]
                }
                """;

        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(200)
                .setHeader("Content-Type", "application/json")
                .setBody(jsonResponse));

        AuthorizationServerMetadata metadata = metadataDiscovery.discoverAuthorizationServer(baseUrl);

        assertNull(metadata.getRegistrationEndpoint(),
                "Registration endpoint should be null when not provided");
    }

    @Test
    public void testDiscoverAuthorizationServerDefaultPKCEMethod() throws Exception {
        // Response without code_challenge_methods_supported
        String jsonResponse = """
                {
                    "issuer": "http://localhost:5001",
                    "authorization_endpoint": "http://localhost:5001/oauth/authorize",
                    "token_endpoint": "http://localhost:5001/oauth/token",
                    "grant_types_supported": ["authorization_code"],
                    "response_types_supported": ["code"]
                }
                """;

        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(200)
                .setHeader("Content-Type", "application/json")
                .setBody(jsonResponse));

        AuthorizationServerMetadata metadata = metadataDiscovery.discoverAuthorizationServer(baseUrl);

        assertTrue(metadata.getCodeChallengeMethodsSupported().contains("S256"),
                "Should default to S256 when code_challenge_methods_supported is missing");
    }

    @Test
    public void testDiscoverAuthorizationServerHttpError() {
        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(500)
                .setBody("Internal server error"));

        IOException exception = assertThrows(IOException.class, () -> {
            metadataDiscovery.discoverAuthorizationServer(baseUrl);
        });

        assertTrue(exception.getMessage().contains("Failed to discover authorization server metadata"));
    }

    @Test
    public void testDiscoverAuthorizationServerMalformedJson() {
        mockWebServer.enqueue(new MockResponse()
                .setResponseCode(200)
                .setHeader("Content-Type", "application/json")
                .setBody("{ invalid json }"));

        assertThrows(Exception.class, () -> {
            metadataDiscovery.discoverAuthorizationServer(baseUrl);
        });
    }
}
