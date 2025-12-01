package io.mcp.client.auth;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import io.mcp.client.model.ClientCredentials;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.util.Arrays;

/**
 * Implements OAuth 2.0 Dynamic Client Registration Protocol (RFC 7591).
 * Allows MCP clients to register with authorization servers without manual configuration.
 */
public class DynamicClientRegistration {
    private static final Logger logger = LoggerFactory.getLogger(DynamicClientRegistration.class);
    private static final MediaType JSON = MediaType.get("application/json; charset=utf-8");
    private static final Gson gson = new Gson();

    private final OkHttpClient httpClient;

    public DynamicClientRegistration(OkHttpClient httpClient) {
        this.httpClient = httpClient;
    }

    /**
     * Registers a new OAuth 2.0 client with the authorization server.
     *
     * @param registrationEndpoint the client registration endpoint URL
     * @param clientName the human-readable client name
     * @param redirectUris the redirect URIs for the client
     * @return ClientCredentials containing client_id and optional client_secret
     * @throws IOException if registration fails
     */
    public ClientCredentials register(String registrationEndpoint, String clientName,
                                     String... redirectUris) throws IOException {
        logger.info("Registering client with authorization server: {}", registrationEndpoint);

        JsonObject registrationRequest = new JsonObject();
        registrationRequest.addProperty("client_name", clientName);
        registrationRequest.add("redirect_uris", gson.toJsonTree(Arrays.asList(redirectUris)));
        registrationRequest.add("grant_types", gson.toJsonTree(Arrays.asList("authorization_code", "refresh_token")));
        registrationRequest.add("response_types", gson.toJsonTree(Arrays.asList("code")));
        registrationRequest.addProperty("token_endpoint_auth_method", "client_secret_basic");

        // Specify that we're a public client (native application)
        registrationRequest.addProperty("application_type", "native");

        String requestBody = gson.toJson(registrationRequest);
        logger.debug("Registration request: {}", requestBody);

        Request request = new Request.Builder()
                .url(registrationEndpoint)
                .post(RequestBody.create(requestBody, JSON))
                .addHeader("Accept", "application/json")
                .build();

        try (Response response = httpClient.newCall(request).execute()) {
            String responseBody = response.body() != null ? response.body().string() : "";

            if (!response.isSuccessful()) {
                logger.error("Client registration failed: {} - {}", response.code(), responseBody);
                throw new IOException("Client registration failed: " + response.code() + " - " + responseBody);
            }

            logger.debug("Registration response: {}", responseBody);
            JsonObject responseJson = gson.fromJson(responseBody, JsonObject.class);

            String clientId = responseJson.get("client_id").getAsString();

            ClientCredentials credentials = new ClientCredentials(
                    clientId,
                    responseJson.has("client_secret")
                            ? java.util.Optional.of(responseJson.get("client_secret").getAsString())
                            : java.util.Optional.empty(),
                    responseJson.has("registration_access_token")
                            ? java.util.Optional.of(responseJson.get("registration_access_token").getAsString())
                            : java.util.Optional.empty(),
                    responseJson.has("registration_client_uri")
                            ? java.util.Optional.of(responseJson.get("registration_client_uri").getAsString())
                            : java.util.Optional.empty());

            logger.info("Client registered successfully: {}", credentials);
            return credentials;
        }
    }
}
