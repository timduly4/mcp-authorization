package io.mcp.client.model;

import javax.annotation.Nullable;
import java.util.List;

/**
 * Represents OAuth 2.0 Authorization Server Metadata (RFC 8414).
 */
public class AuthorizationServerMetadata {
    private final String issuer;
    private final String authorizationEndpoint;
    private final String tokenEndpoint;
    @Nullable
    private final String registrationEndpoint;
    private final List<String> grantTypesSupported;
    private final List<String> responseTypesSupported;
    private final List<String> codeChallengeMethodsSupported;

    public AuthorizationServerMetadata(String issuer, String authorizationEndpoint,
                                      String tokenEndpoint, @Nullable String registrationEndpoint,
                                      List<String> grantTypesSupported,
                                      List<String> responseTypesSupported,
                                      List<String> codeChallengeMethodsSupported) {
        this.issuer = issuer;
        this.authorizationEndpoint = authorizationEndpoint;
        this.tokenEndpoint = tokenEndpoint;
        this.registrationEndpoint = registrationEndpoint;
        this.grantTypesSupported = grantTypesSupported;
        this.responseTypesSupported = responseTypesSupported;
        this.codeChallengeMethodsSupported = codeChallengeMethodsSupported;
    }

    public String getIssuer() {
        return issuer;
    }

    public String getAuthorizationEndpoint() {
        return authorizationEndpoint;
    }

    public String getTokenEndpoint() {
        return tokenEndpoint;
    }

    @Nullable
    public String getRegistrationEndpoint() {
        return registrationEndpoint;
    }

    public List<String> getGrantTypesSupported() {
        return grantTypesSupported;
    }

    public List<String> getResponseTypesSupported() {
        return responseTypesSupported;
    }

    public List<String> getCodeChallengeMethodsSupported() {
        return codeChallengeMethodsSupported;
    }

    @Override
    public String toString() {
        return "AuthorizationServerMetadata{" +
                "issuer='" + issuer + '\'' +
                ", authorizationEndpoint='" + authorizationEndpoint + '\'' +
                ", tokenEndpoint='" + tokenEndpoint + '\'' +
                ", registrationEndpoint='" + registrationEndpoint + '\'' +
                '}';
    }
}
