package io.mcp.client.model;

import javax.annotation.Nullable;

/**
 * Represents an OAuth 2.0 token response.
 */
public class TokenResponse {
    private final String accessToken;
    private final String tokenType;
    @Nullable
    private final Long expiresIn;
    @Nullable
    private final String refreshToken;
    @Nullable
    private final String scope;

    public TokenResponse(String accessToken, String tokenType, @Nullable Long expiresIn,
                        @Nullable String refreshToken, @Nullable String scope) {
        this.accessToken = accessToken;
        this.tokenType = tokenType;
        this.expiresIn = expiresIn;
        this.refreshToken = refreshToken;
        this.scope = scope;
    }

    public String getAccessToken() {
        return accessToken;
    }

    public String getTokenType() {
        return tokenType;
    }

    @Nullable
    public Long getExpiresIn() {
        return expiresIn;
    }

    @Nullable
    public String getRefreshToken() {
        return refreshToken;
    }

    @Nullable
    public String getScope() {
        return scope;
    }

    @Override
    public String toString() {
        return "TokenResponse{" +
                "tokenType='" + tokenType + '\'' +
                ", expiresIn=" + expiresIn +
                ", scope='" + scope + '\'' +
                ", hasRefreshToken=" + (refreshToken != null) +
                '}';
    }
}
