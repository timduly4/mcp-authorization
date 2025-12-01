package io.mcp.example;

import com.google.gson.JsonObject;
import io.mcp.client.MCPClient;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Scanner;

/**
 * Example MCP client demonstrating OAuth 2.1 authorization with dynamic client registration.
 */
public class ExampleClient {
    private static final String MCP_SERVER_URI = "http://localhost:5001";
    private static final String CLIENT_NAME = "Example MCP Client";
    private static final int REDIRECT_PORT = 8080;
    private static final String REDIRECT_URI = "http://localhost:" + REDIRECT_PORT + "/callback";

    public static void main(String[] args) {
        try {
            runExample();
        } catch (Exception e) {
            System.err.println("Error: " + e.getMessage());
            e.printStackTrace();
            System.exit(1);
        }
    }

    private static void runExample() throws IOException {
        System.out.println("=== MCP Client with OAuth 2.1 Authorization ===\n");

        // Create MCP client
        MCPClient client = new MCPClient(MCP_SERVER_URI);
        System.out.println("Created MCP client for: " + MCP_SERVER_URI);

        // Initialize authorization flow
        System.out.println("\n1. Initializing authorization...");
        MCPClient.AuthorizationContext authContext = client.initializeAuthorization(
                CLIENT_NAME,
                REDIRECT_URI
        );

        System.out.println("   ✓ Dynamic client registration complete");
        System.out.println("   ✓ Authorization server discovered");

        // Open authorization URL in browser
        System.out.println("\n2. User authorization required");
        System.out.println("   Please visit this URL to authorize:");
        System.out.println("\n   " + authContext.getAuthorizationUrl() + "\n");

        // Option 1: Automatically open browser (platform-dependent)
        // openBrowser(authContext.getAuthorizationUrl());

        // Option 2: Wait for user to paste the authorization code
        String authorizationCode = waitForAuthorizationCallback();

        if (authorizationCode == null) {
            System.err.println("Failed to receive authorization code");
            System.exit(1);
        }

        System.out.println("\n3. Exchanging authorization code for tokens...");
        client.completeAuthorization(authorizationCode, authContext);
        System.out.println("   ✓ Access token obtained");

        // Make authenticated MCP requests
        System.out.println("\n4. Making authenticated MCP requests...");

        // Example: List resources
        JsonObject listResourcesRequest = new JsonObject();
        listResourcesRequest.addProperty("jsonrpc", "2.0");
        listResourcesRequest.addProperty("method", "resources/list");
        listResourcesRequest.addProperty("id", 1);

        String response = client.makeRequest("/mcp/v1", listResourcesRequest);
        System.out.println("   Response: " + response);

        // Example: Read a resource
        JsonObject readResourceRequest = new JsonObject();
        readResourceRequest.addProperty("jsonrpc", "2.0");
        readResourceRequest.addProperty("method", "resources/read");
        JsonObject params = new JsonObject();
        params.addProperty("uri", "file:///example.txt");
        readResourceRequest.add("params", params);
        readResourceRequest.addProperty("id", 2);

        response = client.makeRequest("/mcp/v1", readResourceRequest);
        System.out.println("   Response: " + response);

        System.out.println("\n✓ Example complete!");
    }

    /**
     * Waits for the OAuth callback by running a temporary local HTTP server.
     * Returns the authorization code from the callback URL.
     */
    private static String waitForAuthorizationCallback() {
        System.out.println("   Starting local callback server on port " + REDIRECT_PORT + "...");

        try (ServerSocket serverSocket = new ServerSocket(REDIRECT_PORT)) {
            System.out.println("   Waiting for authorization callback...");

            try (Socket clientSocket = serverSocket.accept();
                 BufferedReader in = new BufferedReader(
                         new InputStreamReader(clientSocket.getInputStream()))) {

                String requestLine = in.readLine();
                if (requestLine != null && requestLine.startsWith("GET")) {
                    String[] parts = requestLine.split(" ");
                    if (parts.length >= 2) {
                        String path = parts[1];
                        if (path.contains("code=")) {
                            // Extract authorization code
                            String query = path.substring(path.indexOf('?') + 1);
                            for (String param : query.split("&")) {
                                String[] keyValue = param.split("=");
                                if (keyValue.length == 2 && keyValue[0].equals("code")) {
                                    String code = keyValue[1];

                                    // Send success response to browser
                                    String response = "HTTP/1.1 200 OK\r\n" +
                                            "Content-Type: text/html\r\n" +
                                            "\r\n" +
                                            "<html><body>" +
                                            "<h1>Authorization Successful!</h1>" +
                                            "<p>You can close this window and return to the application.</p>" +
                                            "</body></html>";
                                    clientSocket.getOutputStream().write(response.getBytes());

                                    System.out.println("   ✓ Authorization code received");
                                    return code;
                                }
                            }
                        }
                    }
                }
            }
        } catch (IOException e) {
            System.err.println("Error waiting for callback: " + e.getMessage());
        }

        return null;
    }

    /**
     * Alternative: Prompt user to paste authorization code manually.
     */
    private static String promptForAuthorizationCode() {
        System.out.print("   Paste the authorization code here: ");
        Scanner scanner = new Scanner(System.in);
        return scanner.nextLine().trim();
    }

    /**
     * Opens URL in default browser (platform-dependent).
     */
    private static void openBrowser(String url) {
        try {
            String os = System.getProperty("os.name").toLowerCase();
            if (os.contains("win")) {
                Runtime.getRuntime().exec("rundll32 url.dll,FileProtocolHandler " + url);
            } else if (os.contains("mac")) {
                Runtime.getRuntime().exec("open " + url);
            } else if (os.contains("nix") || os.contains("nux")) {
                Runtime.getRuntime().exec("xdg-open " + url);
            }
        } catch (IOException e) {
            System.err.println("Could not open browser automatically: " + e.getMessage());
        }
    }
}
