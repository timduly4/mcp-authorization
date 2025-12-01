package io.mcp.client.model;

import java.util.Optional;

/**
 * Represents OAuth 2.0 client credentials obtained from dynamic client registration.
 */
public class ClientCredentials {
    private final String clientId;
    private final Optional<String> clientSecret;
    private final Optional<String> registrationAccessToken;
    private final Optional<String> registrationClientUri;

    public ClientCredentials(String clientId, Optional<String> clientSecret,
                           Optional<String> registrationAccessToken,
                           Optional<String> registrationClientUri) {
        this.clientId = clientId;
        this.clientSecret = clientSecret;
        this.registrationAccessToken = registrationAccessToken;
        this.registrationClientUri = registrationClientUri;
    }

    public String getClientId() {
        return clientId;
    }

    public Optional<String> getClientSecret() {
        return clientSecret;
    }

    public Optional<String> getRegistrationAccessToken() {
        return registrationAccessToken;
    }

    public Optional<String> getRegistrationClientUri() {
        return registrationClientUri;
    }

    @Override
    public String toString() {
        return "ClientCredentials{" +
                "clientId='" + clientId + '\'' +
                ", clientSecret='" + (clientSecret.isPresent() ? "***" : "none") + '\'' +
                ", registrationClientUri=" + registrationClientUri.map(uri -> "'" + uri + "'").orElse("none") +
                '}';
    }
}
