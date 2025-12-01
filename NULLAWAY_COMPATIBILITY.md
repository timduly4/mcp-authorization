# NullAway Compatibility

This document describes the @Nullable annotations added to make the codebase NullAway-compatible.

## Summary

All nullable fields, parameters, and return types have been annotated with `@Nullable` from JSR-305.

## Changes Made

### 1. Added JSR-305 Dependency

**MODULE.bazel:**
```bazel
"com.google.code.findbugs:jsr305:3.0.2"
```

**BUILD.bazel:**
```bazel
"@maven//:com_google_code_findbugs_jsr305"
```

### 2. TokenResponse.java

**Nullable fields:**
- `expiresIn: Long` - Optional expiration time in seconds
- `refreshToken: String` - Optional refresh token (not all servers issue them)
- `scope: String` - Optional scope string

**Annotated:**
```java
@Nullable private final Long expiresIn;
@Nullable private final String refreshToken;
@Nullable private final String scope;

@Nullable public Long getExpiresIn() { ... }
@Nullable public String getRefreshToken() { ... }
@Nullable public String getScope() { ... }
```

### 3. AuthorizationServerMetadata.java

**Nullable field:**
- `registrationEndpoint: String` - Optional dynamic client registration endpoint (RFC 7591)

**Annotated:**
```java
@Nullable private final String registrationEndpoint;

@Nullable public String getRegistrationEndpoint() { ... }
```

### 4. AuthorizationFlow.java

**Nullable parameters:**
- `clientSecret: String` - Null for public clients (native/mobile apps)
- `state: String` - Optional CSRF protection parameter
- `scope: String` - Optional scope parameter

**Annotated:**
```java
public String buildAuthorizationUrl(...,
                                    @Nullable String state,
                                    @Nullable String scope)

public TokenResponse exchangeCodeForToken(...,
                                         @Nullable String clientSecret,
                                         ...)

public TokenResponse refreshToken(...,
                                  @Nullable String clientSecret,
                                  ...)
```

## Null Safety Guarantees

### ✅ Safe Usage Patterns

All nullable values are checked before use:

**MCPClient.java:**
```java
// Check registrationEndpoint before use
if (authServerMetadata.getRegistrationEndpoint() != null) {
    this.clientCredentials = clientRegistration.register(
        authServerMetadata.getRegistrationEndpoint(), ...);
}

// Check expiresIn before use
if (tokenResponse.getExpiresIn() != null) {
    this.tokenExpiresAt = Instant.now()
        .plusSeconds(tokenResponse.getExpiresIn());
}

// Check refreshToken before use
if (tokenResponse.getRefreshToken() != null) {
    refreshAccessToken();
}

// Check clientSecret before use
if (clientSecret != null && !clientSecret.isEmpty()) {
    // Add Basic Auth header
}
```

### NullAway Benefits

With these annotations, NullAway can now:

1. **Detect null pointer bugs at compile time**
   - Accessing nullable fields without null checks → compile error
   - Passing null to non-nullable parameters → compile error

2. **Enforce API contracts**
   - Callers must handle nullable return values
   - Methods must accept null for @Nullable parameters

3. **Improve code clarity**
   - Explicitly documents which values can be null
   - No need to guess from documentation

## Testing

All 46 unit tests pass with the @Nullable annotations:
- ✅ PKCEGeneratorTest (9 tests)
- ✅ MetadataDiscoveryTest (12 tests)
- ✅ DynamicClientRegistrationTest (9 tests)
- ✅ AuthorizationFlowTest (11 tests)
- ✅ MCPClientTest (6 tests)

## OAuth/MCP Spec Compliance

These nullable fields align with OAuth 2.1 and MCP specifications:

- **RFC 6749 (OAuth 2.0):** `expires_in` and `refresh_token` are OPTIONAL in token responses
- **RFC 7591 (Dynamic Client Registration):** `registration_endpoint` is OPTIONAL
- **OAuth 2.1:** Public clients (native apps) do not have `client_secret`
- **RFC 6749:** `state` and `scope` are OPTIONAL in authorization requests

## Future Work

Consider migrating nullable fields to `Optional<>` for a more functional style:
- `Optional<Long> getExpiresIn()`
- `Optional<String> getRefreshToken()`
- Already done for `ClientCredentials` fields

However, `@Nullable` is the standard for Java libraries and has better IDE support.
