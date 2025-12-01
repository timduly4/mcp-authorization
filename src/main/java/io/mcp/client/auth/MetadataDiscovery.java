package io.mcp.client.auth;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import io.mcp.client.model.AuthorizationServerMetadata;
import io.mcp.client.model.ProtectedResourceMetadata;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;

/**
 * Discovers OAuth 2.0 metadata for authorization servers and protected resources.
 * Implements RFC 8414 (Authorization Server Metadata) and RFC 9728 (Protected Resource Metadata).
 */
public class MetadataDiscovery {
    private static final Logger logger = LoggerFactory.getLogger(MetadataDiscovery.class);
    private static final Gson gson = new Gson();

    private final OkHttpClient httpClient;

    public MetadataDiscovery(OkHttpClient httpClient) {
        this.httpClient = httpClient;
    }

    /**
     * Discovers protected resource metadata (RFC 9728) from the MCP server.
     * Retrieves from /.well-known/oauth-protected-resource
     *
     * @param mcpServerUri the base URI of the MCP server
     * @return ProtectedResourceMetadata containing authorization server locations
     * @throws IOException if discovery fails
     */
    public ProtectedResourceMetadata discoverProtectedResource(String mcpServerUri) throws IOException {
        URI baseUri = URI.create(mcpServerUri);
        String wellKnownUrl = String.format("%s://%s%s/.well-known/oauth-protected-resource",
                baseUri.getScheme(),
                baseUri.getAuthority(),
                baseUri.getPath().isEmpty() || baseUri.getPath().equals("/") ? "" : baseUri.getPath());

        logger.info("Discovering protected resource metadata from: {}", wellKnownUrl);

        Request request = new Request.Builder()
                .url(wellKnownUrl)
                .get()
                .addHeader("Accept", "application/json")
                .build();

        try (Response response = httpClient.newCall(request).execute()) {
            String responseBody = response.body() != null ? response.body().string() : "";

            if (!response.isSuccessful()) {
                logger.error("Protected resource metadata discovery failed: {} - {}",
                        response.code(), responseBody);
                throw new IOException("Failed to discover protected resource metadata: " +
                        response.code());
            }

            logger.debug("Protected resource metadata: {}", responseBody);
            JsonObject metadata = gson.fromJson(responseBody, JsonObject.class);

            String resource = metadata.has("resource")
                    ? metadata.get("resource").getAsString()
                    : mcpServerUri;

            List<String> authorizationServers = new ArrayList<>();
            if (metadata.has("authorization_servers")) {
                JsonArray servers = metadata.getAsJsonArray("authorization_servers");
                for (int i = 0; i < servers.size(); i++) {
                    authorizationServers.add(servers.get(i).getAsString());
                }
            }

            if (authorizationServers.isEmpty()) {
                throw new IOException("No authorization servers found in protected resource metadata");
            }

            return new ProtectedResourceMetadata(resource, authorizationServers);
        }
    }

    /**
     * Discovers authorization server metadata (RFC 8414).
     * Retrieves from /.well-known/oauth-authorization-server
     *
     * @param authorizationServerUri the authorization server URI
     * @return AuthorizationServerMetadata containing endpoints and capabilities
     * @throws IOException if discovery fails
     */
    public AuthorizationServerMetadata discoverAuthorizationServer(String authorizationServerUri)
            throws IOException {
        URI baseUri = URI.create(authorizationServerUri);
        String wellKnownUrl = String.format("%s://%s%s/.well-known/oauth-authorization-server",
                baseUri.getScheme(),
                baseUri.getAuthority(),
                baseUri.getPath().isEmpty() || baseUri.getPath().equals("/") ? "" : baseUri.getPath());

        logger.info("Discovering authorization server metadata from: {}", wellKnownUrl);

        Request request = new Request.Builder()
                .url(wellKnownUrl)
                .get()
                .addHeader("Accept", "application/json")
                .build();

        try (Response response = httpClient.newCall(request).execute()) {
            String responseBody = response.body() != null ? response.body().string() : "";

            if (!response.isSuccessful()) {
                logger.error("Authorization server metadata discovery failed: {} - {}",
                        response.code(), responseBody);
                throw new IOException("Failed to discover authorization server metadata: " +
                        response.code());
            }

            logger.debug("Authorization server metadata: {}", responseBody);
            JsonObject metadata = gson.fromJson(responseBody, JsonObject.class);

            String issuer = metadata.get("issuer").getAsString();
            String authorizationEndpoint = metadata.get("authorization_endpoint").getAsString();
            String tokenEndpoint = metadata.get("token_endpoint").getAsString();
            String registrationEndpoint = metadata.has("registration_endpoint")
                    ? metadata.get("registration_endpoint").getAsString()
                    : null;

            List<String> grantTypesSupported = jsonArrayToList(
                    metadata.getAsJsonArray("grant_types_supported"));
            List<String> responseTypesSupported = jsonArrayToList(
                    metadata.getAsJsonArray("response_types_supported"));
            List<String> codeChallengeMethodsSupported = metadata.has("code_challenge_methods_supported")
                    ? jsonArrayToList(metadata.getAsJsonArray("code_challenge_methods_supported"))
                    : List.of("S256");

            return new AuthorizationServerMetadata(
                    issuer,
                    authorizationEndpoint,
                    tokenEndpoint,
                    registrationEndpoint,
                    grantTypesSupported,
                    responseTypesSupported,
                    codeChallengeMethodsSupported
            );
        }
    }

    private List<String> jsonArrayToList(JsonArray jsonArray) {
        List<String> list = new ArrayList<>();
        if (jsonArray != null) {
            for (int i = 0; i < jsonArray.size(); i++) {
                list.add(jsonArray.get(i).getAsString());
            }
        }
        return list;
    }
}
