package io.mcp.client.model;

import java.util.List;

/**
 * Represents OAuth 2.0 Protected Resource Metadata (RFC 9728).
 */
public class ProtectedResourceMetadata {
    private final String resource;
    private final List<String> authorizationServers;

    public ProtectedResourceMetadata(String resource, List<String> authorizationServers) {
        this.resource = resource;
        this.authorizationServers = authorizationServers;
    }

    public String getResource() {
        return resource;
    }

    public List<String> getAuthorizationServers() {
        return authorizationServers;
    }

    @Override
    public String toString() {
        return "ProtectedResourceMetadata{" +
                "resource='" + resource + '\'' +
                ", authorizationServers=" + authorizationServers +
                '}';
    }
}
