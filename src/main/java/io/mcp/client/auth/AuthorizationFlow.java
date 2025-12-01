package io.mcp.client.auth;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import io.mcp.client.model.TokenResponse;
import okhttp3.FormBody;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.annotation.Nullable;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Implements OAuth 2.1 Authorization Code Flow with PKCE and Resource Indicators (RFC 8707).
 * Follows the MCP authorization specification requirements.
 */
public class AuthorizationFlow {
    private static final Logger logger = LoggerFactory.getLogger(AuthorizationFlow.class);
    private static final Gson gson = new Gson();

    private final OkHttpClient httpClient;

    public AuthorizationFlow(OkHttpClient httpClient) {
        this.httpClient = httpClient;
    }

    /**
     * Builds the authorization URL for the user to visit.
     * Includes PKCE code_challenge and resource parameter per MCP spec.
     *
     * @param authorizationEndpoint the authorization endpoint URL
     * @param clientId the OAuth client ID
     * @param redirectUri the redirect URI
     * @param resourceUri the MCP server URI (for resource parameter)
     * @param pkceParams the PKCE parameters
     * @param state optional state parameter for CSRF protection
     * @param scope optional scope parameter
     * @return the authorization URL
     */
    public String buildAuthorizationUrl(String authorizationEndpoint, String clientId,
                                       String redirectUri, String resourceUri,
                                       PKCEGenerator.PKCEParams pkceParams,
                                       @Nullable String state, @Nullable String scope) {
        StringBuilder url = new StringBuilder(authorizationEndpoint);
        url.append("?response_type=code");
        url.append("&client_id=").append(urlEncode(clientId));
        url.append("&redirect_uri=").append(urlEncode(redirectUri));
        url.append("&code_challenge=").append(urlEncode(pkceParams.getCodeChallenge()));
        url.append("&code_challenge_method=").append(pkceParams.getCodeChallengeMethod());

        // REQUIRED: Resource parameter (RFC 8707) - must be included per MCP spec
        url.append("&resource=").append(urlEncode(resourceUri));

        if (state != null && !state.isEmpty()) {
            url.append("&state=").append(urlEncode(state));
        }

        if (scope != null && !scope.isEmpty()) {
            url.append("&scope=").append(urlEncode(scope));
        }

        return url.toString();
    }

    /**
     * Exchanges authorization code for access token.
     * Includes PKCE code_verifier and resource parameter per MCP spec.
     *
     * @param tokenEndpoint the token endpoint URL
     * @param clientId the OAuth client ID
     * @param clientSecret the OAuth client secret (null for public clients)
     * @param code the authorization code
     * @param redirectUri the redirect URI
     * @param resourceUri the MCP server URI (for resource parameter)
     * @param codeVerifier the PKCE code verifier
     * @return TokenResponse containing access_token and optional refresh_token
     * @throws IOException if token exchange fails
     */
    public TokenResponse exchangeCodeForToken(String tokenEndpoint, String clientId,
                                             @Nullable String clientSecret, String code,
                                             String redirectUri, String resourceUri,
                                             String codeVerifier) throws IOException {
        logger.info("Exchanging authorization code for access token");

        FormBody.Builder formBuilder = new FormBody.Builder()
                .add("grant_type", "authorization_code")
                .add("code", code)
                .add("redirect_uri", redirectUri)
                .add("client_id", clientId)
                .add("code_verifier", codeVerifier)
                // REQUIRED: Resource parameter (RFC 8707) - must be included per MCP spec
                .add("resource", resourceUri);

        Request.Builder requestBuilder = new Request.Builder()
                .url(tokenEndpoint)
                .post(formBuilder.build())
                .addHeader("Accept", "application/json");

        // Add client authentication if client_secret is provided
        if (clientSecret != null && !clientSecret.isEmpty()) {
            String credentials = clientId + ":" + clientSecret;
            String basicAuth = "Basic " + Base64.getEncoder()
                    .encodeToString(credentials.getBytes(StandardCharsets.UTF_8));
            requestBuilder.addHeader("Authorization", basicAuth);
        }

        Request request = requestBuilder.build();

        try (Response response = httpClient.newCall(request).execute()) {
            String responseBody = response.body() != null ? response.body().string() : "";

            if (!response.isSuccessful()) {
                logger.error("Token exchange failed: {} - {}", response.code(), responseBody);
                throw new IOException("Token exchange failed: " + response.code() + " - " + responseBody);
            }

            logger.debug("Token response received");
            return parseTokenResponse(responseBody);
        }
    }

    /**
     * Refreshes an access token using a refresh token.
     * Includes resource parameter per MCP spec.
     *
     * @param tokenEndpoint the token endpoint URL
     * @param clientId the OAuth client ID
     * @param clientSecret the OAuth client secret (null for public clients)
     * @param refreshToken the refresh token
     * @param resourceUri the MCP server URI (for resource parameter)
     * @return TokenResponse containing new access_token
     * @throws IOException if token refresh fails
     */
    public TokenResponse refreshToken(String tokenEndpoint, String clientId,
                                     @Nullable String clientSecret, String refreshToken,
                                     String resourceUri) throws IOException {
        logger.info("Refreshing access token");

        FormBody.Builder formBuilder = new FormBody.Builder()
                .add("grant_type", "refresh_token")
                .add("refresh_token", refreshToken)
                .add("client_id", clientId)
                // REQUIRED: Resource parameter (RFC 8707)
                .add("resource", resourceUri);

        Request.Builder requestBuilder = new Request.Builder()
                .url(tokenEndpoint)
                .post(formBuilder.build())
                .addHeader("Accept", "application/json");

        // Add client authentication if client_secret is provided
        if (clientSecret != null && !clientSecret.isEmpty()) {
            String credentials = clientId + ":" + clientSecret;
            String basicAuth = "Basic " + Base64.getEncoder()
                    .encodeToString(credentials.getBytes(StandardCharsets.UTF_8));
            requestBuilder.addHeader("Authorization", basicAuth);
        }

        Request request = requestBuilder.build();

        try (Response response = httpClient.newCall(request).execute()) {
            String responseBody = response.body() != null ? response.body().string() : "";

            if (!response.isSuccessful()) {
                logger.error("Token refresh failed: {} - {}", response.code(), responseBody);
                throw new IOException("Token refresh failed: " + response.code() + " - " + responseBody);
            }

            logger.debug("Token refreshed successfully");
            return parseTokenResponse(responseBody);
        }
    }

    private TokenResponse parseTokenResponse(String responseBody) {
        JsonObject json = gson.fromJson(responseBody, JsonObject.class);

        String accessToken = json.get("access_token").getAsString();
        String tokenType = json.get("token_type").getAsString();
        Long expiresIn = json.has("expires_in") ? json.get("expires_in").getAsLong() : null;
        String refreshToken = json.has("refresh_token") ? json.get("refresh_token").getAsString() : null;
        String scope = json.has("scope") ? json.get("scope").getAsString() : null;

        return new TokenResponse(accessToken, tokenType, expiresIn, refreshToken, scope);
    }

    private String urlEncode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
