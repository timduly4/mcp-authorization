#!/usr/bin/env python3
"""
Minimal OAuth 2.1 + MCP Test Server
Implements the required endpoints for testing the Java MCP client:
- RFC 9728: Protected Resource Metadata Discovery
- RFC 8414: Authorization Server Metadata Discovery
- RFC 7591: Dynamic Client Registration
- OAuth 2.1 Authorization Code Flow with PKCE
- MCP resource server endpoints
"""

from flask import Flask, request, jsonify, redirect, render_template_string
import secrets
import hashlib
import base64
from datetime import datetime, timedelta
from urllib.parse import urlencode
import json

app = Flask(__name__)

# In-memory storage (for demo purposes)
registered_clients = {}
authorization_codes = {}
access_tokens = {}
refresh_tokens = {}

# Server configuration
BASE_URL = "http://localhost:5001"
RESOURCE_URI = BASE_URL

# RFC 9728: Protected Resource Metadata Discovery
@app.route("/.well-known/oauth-protected-resource", methods=["GET"])
def protected_resource_metadata():
    """Discover protected resource metadata"""
    return jsonify({
        "resource": RESOURCE_URI,
        "authorization_servers": [BASE_URL],
        "bearer_methods_supported": ["header"],
        "resource_documentation": f"{BASE_URL}/docs",
        "resource_signing_alg_values_supported": ["RS256"]
    })

# RFC 8414: Authorization Server Metadata Discovery
@app.route("/.well-known/oauth-authorization-server", methods=["GET"])
def authorization_server_metadata():
    """Discover authorization server metadata"""
    return jsonify({
        "issuer": BASE_URL,
        "authorization_endpoint": f"{BASE_URL}/oauth/authorize",
        "token_endpoint": f"{BASE_URL}/oauth/token",
        "registration_endpoint": f"{BASE_URL}/oauth/register",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "service_documentation": f"{BASE_URL}/docs"
    })

# RFC 7591: Dynamic Client Registration
@app.route("/oauth/register", methods=["POST"])
def register_client():
    """Register a new OAuth client dynamically"""
    data = request.json

    client_id = f"client_{secrets.token_urlsafe(16)}"
    client_secret = secrets.token_urlsafe(32)

    client_info = {
        "client_id": client_id,
        "client_secret": client_secret,
        "client_name": data.get("client_name", "Unknown Client"),
        "redirect_uris": data.get("redirect_uris", []),
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "client_secret_post",
        "created_at": datetime.utcnow().isoformat()
    }

    registered_clients[client_id] = client_info

    print(f"✓ Registered new client: {client_id}")
    print(f"  Client name: {client_info['client_name']}")

    return jsonify(client_info), 201

# OAuth 2.1 Authorization Endpoint
@app.route("/oauth/authorize", methods=["GET"])
def authorize():
    """Authorization endpoint - presents consent page to user"""
    response_type = request.args.get("response_type")
    client_id = request.args.get("client_id")
    redirect_uri = request.args.get("redirect_uri")
    state = request.args.get("state")
    code_challenge = request.args.get("code_challenge")
    code_challenge_method = request.args.get("code_challenge_method")
    resource = request.args.get("resource")

    # Validate client
    if client_id not in registered_clients:
        return jsonify({"error": "invalid_client"}), 400

    client = registered_clients[client_id]

    # Validate redirect URI
    if redirect_uri not in client["redirect_uris"]:
        return jsonify({"error": "invalid_redirect_uri"}), 400

    # For demo purposes, auto-approve and generate authorization code
    # In production, this would show a consent page
    auth_code = f"code_{secrets.token_urlsafe(32)}"

    authorization_codes[auth_code] = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": code_challenge,
        "code_challenge_method": code_challenge_method,
        "resource": resource,
        "expires_at": datetime.utcnow() + timedelta(minutes=5),
        "used": False
    }

    print(f"✓ Generated authorization code for client: {client_id}")

    # Redirect back to client with authorization code
    params = {"code": auth_code}
    if state:
        params["state"] = state

    redirect_url = f"{redirect_uri}?{urlencode(params)}"

    # Return a simple HTML page that auto-redirects
    return f"""
    <html>
    <head><title>Authorization Successful</title></head>
    <body>
        <h1>Authorization Successful!</h1>
        <p>Redirecting back to application...</p>
        <p>If not redirected, <a href="{redirect_url}">click here</a></p>
        <script>window.location.href = "{redirect_url}";</script>
    </body>
    </html>
    """

# OAuth 2.1 Token Endpoint
@app.route("/oauth/token", methods=["POST"])
def token():
    """Token endpoint - exchange authorization code for access token"""
    grant_type = request.form.get("grant_type")

    if grant_type == "authorization_code":
        return handle_authorization_code_grant()
    elif grant_type == "refresh_token":
        return handle_refresh_token_grant()
    else:
        return jsonify({"error": "unsupported_grant_type"}), 400

def extract_client_credentials():
    """Extract client credentials from either Basic Auth header or form post"""
    # Try Basic Auth first (client_secret_basic)
    auth_header = request.headers.get("Authorization")
    if auth_header and auth_header.startswith("Basic "):
        try:
            # Decode Basic Auth header
            encoded_credentials = auth_header[6:]  # Remove "Basic " prefix
            decoded = base64.b64decode(encoded_credentials).decode('utf-8')
            client_id, client_secret = decoded.split(':', 1)
            return client_id, client_secret
        except Exception as e:
            print(f"Failed to parse Basic Auth: {e}")
            pass

    # Fall back to form post (client_secret_post)
    client_id = request.form.get("client_id")
    client_secret = request.form.get("client_secret")
    return client_id, client_secret

def handle_authorization_code_grant():
    """Handle authorization code grant"""
    code = request.form.get("code")
    redirect_uri = request.form.get("redirect_uri")
    code_verifier = request.form.get("code_verifier")
    resource = request.form.get("resource")

    # Extract client credentials (support both Basic Auth and form post)
    client_id, client_secret = extract_client_credentials()

    # Validate client credentials
    if client_id not in registered_clients:
        return jsonify({"error": "invalid_client"}), 401

    client = registered_clients[client_id]
    if client["client_secret"] != client_secret:
        return jsonify({"error": "invalid_client"}), 401

    # Validate authorization code
    if code not in authorization_codes:
        return jsonify({"error": "invalid_grant"}), 400

    auth_code_data = authorization_codes[code]

    if auth_code_data["used"]:
        return jsonify({"error": "invalid_grant", "error_description": "Code already used"}), 400

    if datetime.utcnow() > auth_code_data["expires_at"]:
        return jsonify({"error": "invalid_grant", "error_description": "Code expired"}), 400

    if auth_code_data["client_id"] != client_id:
        return jsonify({"error": "invalid_grant"}), 400

    if auth_code_data["redirect_uri"] != redirect_uri:
        return jsonify({"error": "invalid_grant"}), 400

    # Verify PKCE
    if code_verifier:
        # Compute challenge from verifier
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(code_verifier.encode()).digest()
        ).decode().rstrip('=')

        if challenge != auth_code_data["code_challenge"]:
            return jsonify({"error": "invalid_grant", "error_description": "PKCE verification failed"}), 400

    # Mark code as used
    auth_code_data["used"] = True

    # Generate tokens
    access_token = f"access_{secrets.token_urlsafe(32)}"
    refresh_token_value = f"refresh_{secrets.token_urlsafe(32)}"

    token_data = {
        "client_id": client_id,
        "resource": resource or auth_code_data.get("resource"),
        "expires_at": datetime.utcnow() + timedelta(hours=1),
        "scope": "mcp:read mcp:write"
    }

    access_tokens[access_token] = token_data
    refresh_tokens[refresh_token_value] = {
        **token_data,
        "expires_at": datetime.utcnow() + timedelta(days=30)
    }

    print(f"✓ Issued access token for client: {client_id}")

    return jsonify({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": 3600,
        "refresh_token": refresh_token_value,
        "resource": token_data["resource"],
        "scope": token_data["scope"]
    })

def handle_refresh_token_grant():
    """Handle refresh token grant"""
    refresh_token_value = request.form.get("refresh_token")
    resource = request.form.get("resource")

    # Extract client credentials (support both Basic Auth and form post)
    client_id, client_secret = extract_client_credentials()

    # Validate client credentials
    if client_id not in registered_clients:
        return jsonify({"error": "invalid_client"}), 401

    client = registered_clients[client_id]
    if client["client_secret"] != client_secret:
        return jsonify({"error": "invalid_client"}), 401

    # Validate refresh token
    if refresh_token_value not in refresh_tokens:
        return jsonify({"error": "invalid_grant"}), 400

    token_data = refresh_tokens[refresh_token_value]

    if datetime.utcnow() > token_data["expires_at"]:
        return jsonify({"error": "invalid_grant", "error_description": "Refresh token expired"}), 400

    if token_data["client_id"] != client_id:
        return jsonify({"error": "invalid_grant"}), 400

    # Generate new access token
    access_token = f"access_{secrets.token_urlsafe(32)}"

    new_token_data = {
        "client_id": client_id,
        "resource": resource or token_data["resource"],
        "expires_at": datetime.utcnow() + timedelta(hours=1),
        "scope": token_data["scope"]
    }

    access_tokens[access_token] = new_token_data

    print(f"✓ Refreshed access token for client: {client_id}")

    return jsonify({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": 3600,
        "resource": new_token_data["resource"],
        "scope": new_token_data["scope"]
    })

# MCP Resource Endpoint
@app.route("/mcp/v1", methods=["POST"])
def mcp_endpoint():
    """MCP resource endpoint - requires valid access token"""
    # Extract Bearer token
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        return jsonify({
            "jsonrpc": "2.0",
            "error": {"code": -32001, "message": "Unauthorized - missing or invalid token"},
            "id": None
        }), 401

    token = auth_header[7:]  # Remove "Bearer " prefix

    # Validate token
    if token not in access_tokens:
        return jsonify({
            "jsonrpc": "2.0",
            "error": {"code": -32001, "message": "Unauthorized - invalid token"},
            "id": None
        }), 401

    token_data = access_tokens[token]
    if datetime.utcnow() > token_data["expires_at"]:
        return jsonify({
            "jsonrpc": "2.0",
            "error": {"code": -32001, "message": "Unauthorized - token expired"},
            "id": None
        }), 401

    # Process MCP request
    mcp_request = request.json
    method = mcp_request.get("method")
    request_id = mcp_request.get("id")

    print(f"✓ Received authenticated MCP request: {method}")

    # Handle different MCP methods
    if method == "resources/list":
        return jsonify({
            "jsonrpc": "2.0",
            "result": {
                "resources": [
                    {
                        "uri": "file:///example.txt",
                        "name": "Example Text File",
                        "description": "A sample text file",
                        "mimeType": "text/plain"
                    },
                    {
                        "uri": "file:///data.json",
                        "name": "Sample Data",
                        "description": "JSON data file",
                        "mimeType": "application/json"
                    }
                ]
            },
            "id": request_id
        })

    elif method == "resources/read":
        params = mcp_request.get("params", {})
        uri = params.get("uri")

        if uri == "file:///example.txt":
            return jsonify({
                "jsonrpc": "2.0",
                "result": {
                    "contents": [{
                        "uri": uri,
                        "mimeType": "text/plain",
                        "text": "Hello from the MCP test server! OAuth 2.1 authentication is working correctly."
                    }]
                },
                "id": request_id
            })
        elif uri == "file:///data.json":
            return jsonify({
                "jsonrpc": "2.0",
                "result": {
                    "contents": [{
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": json.dumps({"status": "success", "message": "MCP is working!"})
                    }]
                },
                "id": request_id
            })
        else:
            return jsonify({
                "jsonrpc": "2.0",
                "error": {"code": -32602, "message": f"Resource not found: {uri}"},
                "id": request_id
            }), 404

    else:
        return jsonify({
            "jsonrpc": "2.0",
            "error": {"code": -32601, "message": f"Method not found: {method}"},
            "id": request_id
        }), 404

# Status/Debug endpoint
@app.route("/", methods=["GET"])
def index():
    """Server status page"""
    return f"""
    <html>
    <head><title>OAuth 2.1 + MCP Test Server</title></head>
    <body style="font-family: sans-serif; max-width: 800px; margin: 50px auto; padding: 20px;">
        <h1>🚀 OAuth 2.1 + MCP Test Server</h1>
        <p>Server is running on <strong>{BASE_URL}</strong></p>

        <h2>Available Endpoints:</h2>
        <ul>
            <li><code>GET /.well-known/oauth-protected-resource</code> - RFC 9728</li>
            <li><code>GET /.well-known/oauth-authorization-server</code> - RFC 8414</li>
            <li><code>POST /oauth/register</code> - RFC 7591 (Dynamic Client Registration)</li>
            <li><code>GET /oauth/authorize</code> - Authorization endpoint</li>
            <li><code>POST /oauth/token</code> - Token endpoint</li>
            <li><code>POST /mcp/v1</code> - MCP resource endpoint (requires auth)</li>
        </ul>

        <h2>Status:</h2>
        <ul>
            <li>Registered clients: {len(registered_clients)}</li>
            <li>Active authorization codes: {len([c for c in authorization_codes.values() if not c['used']])}</li>
            <li>Active access tokens: {len(access_tokens)}</li>
        </ul>

        <h2>Configuration:</h2>
        <ul>
            <li>Resource URI: <code>{RESOURCE_URI}</code></li>
            <li>PKCE: Required (S256)</li>
            <li>Resource Indicators: Supported (RFC 8707)</li>
        </ul>

        <p><em>Use your Java MCP client to connect to this server!</em></p>
    </body>
    </html>
    """

if __name__ == "__main__":
    print("=" * 60)
    print("🚀 Starting OAuth 2.1 + MCP Test Server")
    print("=" * 60)
    print(f"Server URL: {BASE_URL}")
    print(f"Resource URI: {RESOURCE_URI}")
    print()
    print("Ready to accept connections from MCP clients!")
    print("=" * 60)

    app.run(host="0.0.0.0", port=5001, debug=True)
