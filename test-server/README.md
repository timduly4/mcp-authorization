# OAuth 2.1 + MCP Test Server

A minimal test server that implements OAuth 2.1 with PKCE and Model Context Protocol (MCP) endpoints for testing the Java MCP client.

## Features

- **RFC 9728**: Protected Resource Metadata Discovery
- **RFC 8414**: Authorization Server Metadata Discovery
- **RFC 7591**: Dynamic Client Registration
- **RFC 7636**: PKCE (Proof Key for Code Exchange)
- **RFC 8707**: Resource Indicators
- **OAuth 2.1**: Authorization Code Flow with automatic consent
- **MCP**: JSON-RPC 2.0 endpoints for resources

## Requirements

- Python 3.7+
- Flask

## Installation

```bash
# Install dependencies
pip install -r requirements.txt

# Or use pip directly
pip install Flask
```

## Running the Server

```bash
python oauth_mcp_server.py
```

The server will start on `http://localhost:5000`

## Testing with the Java Client

1. **Start the test server** (in one terminal):
   ```bash
   cd test-server
   python oauth_mcp_server.py
   ```

2. **Run the Java client** (in another terminal):
   ```bash
   cd ..
   bazel run //:example
   ```

3. **Follow the authorization flow**:
   - The client will display an authorization URL
   - Open the URL in your browser
   - The server will auto-approve and redirect back with an authorization code
   - The client will exchange the code for tokens
   - The client will make authenticated MCP requests

## Endpoints

### Discovery Endpoints
- `GET /.well-known/oauth-protected-resource` - Resource metadata
- `GET /.well-known/oauth-authorization-server` - Auth server metadata

### OAuth Endpoints
- `POST /oauth/register` - Dynamic client registration
- `GET /oauth/authorize` - Authorization endpoint (auto-approves)
- `POST /oauth/token` - Token endpoint (authorization_code and refresh_token grants)

### MCP Endpoints
- `POST /mcp/v1` - MCP JSON-RPC endpoint (requires Bearer token)

### Supported MCP Methods
- `resources/list` - List available resources
- `resources/read` - Read a specific resource

## Available Test Resources

- `file:///example.txt` - Sample text file
- `file:///data.json` - Sample JSON file

## Example Request Flow

1. Client discovers resource metadata at `/.well-known/oauth-protected-resource`
2. Client discovers auth server metadata at `/.well-known/oauth-authorization-server`
3. Client registers dynamically at `/oauth/register`
4. Client builds authorization URL and user visits it
5. Server auto-approves and redirects with authorization code
6. Client exchanges code for access token at `/oauth/token`
7. Client makes authenticated MCP request to `/mcp/v1` with Bearer token

## Notes

- This is a **test server** for development only
- Auto-approves all authorization requests (no real consent screen)
- Stores data in memory (lost on restart)
- Uses HTTP (not HTTPS) for local testing
- Tokens expire after 1 hour
- Refresh tokens expire after 30 days
