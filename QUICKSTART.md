# Quick Start Guide

Get the MCP OAuth 2.1 client working with a test server in 2 minutes!

## Step 1: Install Python Dependencies

```bash
cd test-server
pip install -r requirements.txt
```

Or install Flask directly:
```bash
pip install Flask
```

## Step 2: Start the Test Server

In terminal 1:
```bash
cd test-server
python oauth_mcp_server.py
```

You should see:
```
============================================================
🚀 Starting OAuth 2.1 + MCP Test Server
============================================================
Server URL: http://localhost:5000
Resource URI: http://localhost:5000

Ready to accept connections from MCP clients!
============================================================
```

## Step 3: Run the Java Client

In terminal 2 (from the project root):
```bash
bazel run //:example
```

## Step 4: Complete the Authorization Flow

1. The client will print an authorization URL like:
   ```
   Please visit this URL to authorize:
   http://localhost:5000/oauth/authorize?client_id=...
   ```

2. **Open that URL in your browser**

3. The test server will automatically approve and redirect back to the client

4. The client will exchange the authorization code for tokens

5. The client will make authenticated MCP requests and display responses

## Expected Output

### Client Output:
```
=== MCP Client with OAuth 2.1 Authorization ===

Created MCP client for: http://localhost:5000

1. Initializing authorization...
   ✓ Dynamic client registration complete
   ✓ Authorization server discovered

2. User authorization required
   Please visit this URL to authorize:
   http://localhost:5000/oauth/authorize?...

   Starting local callback server on port 8080...
   Waiting for authorization callback...
   ✓ Authorization code received

3. Exchanging authorization code for tokens...
   ✓ Access token obtained

4. Making authenticated MCP requests...
   Response: {"jsonrpc":"2.0","result":{"resources":[...]},"id":1}
   Response: {"jsonrpc":"2.0","result":{"contents":[...]},"id":2}

✓ Example complete!
```

### Server Output:
```
✓ Registered new client: client_...
  Client name: Example MCP Client
✓ Generated authorization code for client: client_...
✓ Issued access token for client: client_...
✓ Received authenticated MCP request: resources/list
✓ Received authenticated MCP request: resources/read
```

## Troubleshooting

### Port 5000 already in use
Change the port in `test-server/oauth_mcp_server.py`:
```python
app.run(host="0.0.0.0", port=5001, debug=True)
```

And update `ExampleClient.java`:
```java
private static final String MCP_SERVER_URI = "http://localhost:5001";
```

### Port 8080 already in use
Change `REDIRECT_PORT` in `ExampleClient.java`:
```java
private static final int REDIRECT_PORT = 8081;
```

### Browser doesn't open automatically
Copy the authorization URL from the terminal and paste it into your browser manually.

## What's Happening?

1. **Discovery**: Client discovers OAuth server endpoints via RFC 9728 and RFC 8414
2. **Registration**: Client registers dynamically via RFC 7591
3. **Authorization**: User authorizes the client (auto-approved by test server)
4. **Token Exchange**: Client exchanges authorization code for access token with PKCE
5. **API Access**: Client makes authenticated MCP requests with Bearer token

## Next Steps

- Check out `test-server/README.md` for more details about the server
- Explore the Java client code in `src/main/java/io/mcp/client/`
- Try modifying the MCP requests in `ExampleClient.java`
- Add your own MCP endpoints to the test server
