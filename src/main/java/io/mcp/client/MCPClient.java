package io.mcp.client;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import io.mcp.client.auth.AuthorizationFlow;
import io.mcp.client.auth.DynamicClientRegistration;
import io.mcp.client.auth.MetadataDiscovery;
import io.mcp.client.auth.PKCEGenerator;
import io.mcp.client.model.AuthorizationServerMetadata;
import io.mcp.client.model.ClientCredentials;
import io.mcp.client.model.ProtectedResourceMetadata;
import io.mcp.client.model.TokenResponse;
import okhttp3.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.URI;
import java.time.Instant;

/**
 * MCP Client with OAuth 2.1 authorization support.
 * Implements the Model Context Protocol authorization specification with:
 * - Dynamic Client Registration (RFC 7591)
 * - Authorization Server Discovery (RFC 8414)
 * - Protected Resource Discovery (RFC 9728)
 * - PKCE (RFC 7636)
 * - Resource Indicators (RFC 8707)
 */
public class MCPClient {
    private static final Logger logger = LoggerFactory.getLogger(MCPClient.class);
    private static final MediaType JSON = MediaType.get("application/json; charset=utf-8");
    private static final Gson gson = new Gson();

    private final String mcpServerUri;
    private final OkHttpClient httpClient;
    private final MetadataDiscovery metadataDiscovery;
    private final DynamicClientRegistration clientRegistration;
    private final AuthorizationFlow authorizationFlow;

    // OAuth state
    private ClientCredentials clientCredentials;
    private TokenResponse tokenResponse;
    private Instant tokenExpiresAt;
    private AuthorizationServerMetadata authServerMetadata;
    private String resourceUri;

    /**
     * Creates a new MCP client for the specified server.
     *
     * @param mcpServerUri the base URI of the MCP server (canonical URI)
     */
    public MCPClient(String mcpServerUri) {
        this.mcpServerUri = normalizeUri(mcpServerUri);
        this.httpClient = new OkHttpClient.Builder().build();
        this.metadataDiscovery = new MetadataDiscovery(httpClient);
        this.clientRegistration = new DynamicClientRegistration(httpClient);
        this.authorizationFlow = new AuthorizationFlow(httpClient);
    }

    /**
     * Creates a new MCP client with a custom HTTP client.
     *
     * @param mcpServerUri the base URI of the MCP server
     * @param httpClient custom OkHttpClient instance
     */
    public MCPClient(String mcpServerUri, OkHttpClient httpClient) {
        this.mcpServerUri = normalizeUri(mcpServerUri);
        this.httpClient = httpClient;
        this.metadataDiscovery = new MetadataDiscovery(httpClient);
        this.clientRegistration = new DynamicClientRegistration(httpClient);
        this.authorizationFlow = new AuthorizationFlow(httpClient);
    }

    /**
     * Initializes the authorization flow.
     * Performs discovery, dynamic client registration, and returns authorization URL.
     *
     * @param clientName the name for the dynamically registered client
     * @param redirectUri the redirect URI (must be localhost or HTTPS)
     * @return AuthorizationContext containing the URL for user authorization
     * @throws IOException if initialization fails
     */
    public AuthorizationContext initializeAuthorization(String clientName, String redirectUri)
            throws IOException {
        logger.info("Initializing authorization for MCP server: {}", mcpServerUri);

        // Step 1: Discover protected resource metadata (RFC 9728)
        ProtectedResourceMetadata protectedResource = metadataDiscovery
                .discoverProtectedResource(mcpServerUri);
        this.resourceUri = protectedResource.getResource();
        logger.info("Protected resource: {}", resourceUri);

        // Step 2: Discover authorization server metadata (RFC 8414)
        String authServerUri = protectedResource.getAuthorizationServers().get(0);
        this.authServerMetadata = metadataDiscovery.discoverAuthorizationServer(authServerUri);
        logger.info("Authorization server: {}", authServerMetadata);

        // Step 3: Dynamic client registration (RFC 7591)
        if (authServerMetadata.getRegistrationEndpoint() != null) {
            this.clientCredentials = clientRegistration.register(
                    authServerMetadata.getRegistrationEndpoint(),
                    clientName,
                    redirectUri
            );
            logger.info("Client registered: {}", clientCredentials);
        } else {
            throw new IOException("Authorization server does not support dynamic client registration");
        }

        // Step 4: Generate PKCE parameters
        PKCEGenerator.PKCEParams pkceParams = PKCEGenerator.generate();

        // Step 5: Build authorization URL
        String authorizationUrl = authorizationFlow.buildAuthorizationUrl(
                authServerMetadata.getAuthorizationEndpoint(),
                clientCredentials.getClientId(),
                redirectUri,
                resourceUri,
                pkceParams,
                generateState(),
                null // scope - can be specified by caller if needed
        );

        logger.info("Authorization URL: {}", authorizationUrl);

        return new AuthorizationContext(authorizationUrl, pkceParams, redirectUri);
    }

    /**
     * Completes the authorization flow by exchanging the authorization code for tokens.
     *
     * @param authorizationCode the authorization code from the redirect
     * @param context the authorization context from initializeAuthorization
     * @throws IOException if token exchange fails
     */
    public void completeAuthorization(String authorizationCode, AuthorizationContext context)
            throws IOException {
        logger.info("Completing authorization flow");

        this.tokenResponse = authorizationFlow.exchangeCodeForToken(
                authServerMetadata.getTokenEndpoint(),
                clientCredentials.getClientId(),
                clientCredentials.getClientSecret().orElse(null),
                authorizationCode,
                context.redirectUri,
                resourceUri,
                context.pkceParams.getCodeVerifier()
        );

        // Calculate token expiration time
        if (tokenResponse.getExpiresIn() != null) {
            this.tokenExpiresAt = Instant.now().plusSeconds(tokenResponse.getExpiresIn());
        }

        logger.info("Authorization complete: {}", tokenResponse);
    }

    /**
     * Makes an authenticated MCP request.
     * Automatically refreshes token if expired.
     *
     * @param endpoint the MCP endpoint (e.g., "/mcp/v1/resources")
     * @param jsonRpcRequest the JSON-RPC request body
     * @return the response body as a string
     * @throws IOException if the request fails
     */
    public String makeRequest(String endpoint, JsonObject jsonRpcRequest) throws IOException {
        ensureValidToken();

        String url = mcpServerUri + endpoint;
        String requestBody = gson.toJson(jsonRpcRequest);

        Request request = new Request.Builder()
                .url(url)
                .post(RequestBody.create(requestBody, JSON))
                .addHeader("Authorization", "Bearer " + tokenResponse.getAccessToken())
                .addHeader("Content-Type", "application/json")
                .build();

        logger.debug("Making MCP request to: {}", url);

        try (Response response = httpClient.newCall(request).execute()) {
            String responseBody = response.body() != null ? response.body().string() : "";

            if (response.code() == 401) {
                logger.warn("Received 401 Unauthorized - token may be invalid");
                throw new IOException("Unauthorized: " + responseBody);
            }

            if (response.code() == 403) {
                logger.warn("Received 403 Forbidden - insufficient permissions");
                throw new IOException("Forbidden: " + responseBody);
            }

            if (!response.isSuccessful()) {
                logger.error("MCP request failed: {} - {}", response.code(), responseBody);
                throw new IOException("Request failed: " + response.code() + " - " + responseBody);
            }

            return responseBody;
        }
    }

    /**
     * Ensures the access token is valid, refreshing if necessary.
     */
    private void ensureValidToken() throws IOException {
        if (tokenResponse == null) {
            throw new IllegalStateException("Not authorized - call completeAuthorization first");
        }

        // Check if token is expired (with 60 second buffer)
        if (tokenExpiresAt != null && Instant.now().plusSeconds(60).isAfter(tokenExpiresAt)) {
            if (tokenResponse.getRefreshToken() != null) {
                logger.info("Access token expired, refreshing...");
                refreshAccessToken();
            } else {
                throw new IOException("Access token expired and no refresh token available");
            }
        }
    }

    /**
     * Refreshes the access token using the refresh token.
     */
    private void refreshAccessToken() throws IOException {
        this.tokenResponse = authorizationFlow.refreshToken(
                authServerMetadata.getTokenEndpoint(),
                clientCredentials.getClientId(),
                clientCredentials.getClientSecret().orElse(null),
                tokenResponse.getRefreshToken(),
                resourceUri
        );

        if (tokenResponse.getExpiresIn() != null) {
            this.tokenExpiresAt = Instant.now().plusSeconds(tokenResponse.getExpiresIn());
        }

        logger.info("Token refreshed successfully");
    }

    /**
     * Normalizes the MCP server URI to canonical form (no trailing slash, no fragment).
     */
    private String normalizeUri(String uri) {
        URI parsed = URI.create(uri);
        if (parsed.getScheme() == null) {
            throw new IllegalArgumentException("URI must include scheme (https://): " + uri);
        }
        if (parsed.getFragment() != null) {
            throw new IllegalArgumentException("URI must not contain fragment: " + uri);
        }

        String normalized = parsed.getScheme() + "://" + parsed.getAuthority();
        if (parsed.getPath() != null && !parsed.getPath().isEmpty() && !parsed.getPath().equals("/")) {
            normalized += parsed.getPath();
        }

        return normalized;
    }

    private String generateState() {
        return java.util.UUID.randomUUID().toString();
    }

    /**
     * Context for completing the authorization flow.
     */
    public static class AuthorizationContext {
        private final String authorizationUrl;
        private final PKCEGenerator.PKCEParams pkceParams;
        private final String redirectUri;

        public AuthorizationContext(String authorizationUrl, PKCEGenerator.PKCEParams pkceParams,
                                   String redirectUri) {
            this.authorizationUrl = authorizationUrl;
            this.pkceParams = pkceParams;
            this.redirectUri = redirectUri;
        }

        public String getAuthorizationUrl() {
            return authorizationUrl;
        }

        public PKCEGenerator.PKCEParams getPkceParams() {
            return pkceParams;
        }

        public String getRedirectUri() {
            return redirectUri;
        }
    }
}
