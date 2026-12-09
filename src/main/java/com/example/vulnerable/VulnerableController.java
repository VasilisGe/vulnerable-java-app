package com.example.vulnerable;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.itextpdf.text.pdf.PdfStructTreeController.returnType;

import org.apache.commons.lang.ObjectUtils.Null;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.util.HtmlUtils;
import org.w3c.dom.Document;
import org.yaml.snakeyaml.Yaml;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;

import java.io.*;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.*;
import java.util.*;

/**
 * Intentionally Vulnerable REST Controller
 * DO NOT USE IN PRODUCTION - FOR SECURITY TESTING ONLY
 */
@RestController
@RequestMapping("/api")
public class VulnerableController {
    // CONSTANT STRINGS
    private static final String KEY_USERNAME = "username";
    private static final String KEY_PASSWORD = "password";
    private static final String KEY_SUCCESS  = "success";
    private static final String KEY_RESULT   = "result";
    private static final String KEY_ERROR    = "error";

    // In-memory user store (simulating database)
    private static final List<Map<String, Object>> users = new ArrayList<>();

    static {
        Map<String, Object> admin = new HashMap<>();
        admin.put("id", 1);
        admin.put(KEY_USERNAME, "admin");
        admin.put(KEY_PASSWORD, "hashed_password");
        admin.put("email", "admin@example.com");
        admin.put("role", "admin");
        users.add(admin);

        Map<String, Object> user = new HashMap<>();
        user.put("id", 2);
        user.put(KEY_USERNAME, "user");
        user.put(KEY_PASSWORD, "hashed_password");
        user.put("email", "user@example.com");
        user.put("role", "user");
        users.add(user);
    }

    @GetMapping("/")
    public String index() {
        return """
                <html>
                <head><title>Vulnerable Java App</title></head>
                <body>
                    <h1>Intentionally Vulnerable Spring Boot Application</h1>
                    <p>This application contains numerous security vulnerabilities for testing purposes.</p>
                    <h2>Available Endpoints:</h2>
                    <ul>
                        <li>POST /api/login - SQL Injection</li>
                        <li>GET /api/exec?cmd=ls - Command Injection</li>
                        <li>GET /api/files?filename=test.txt - Path Traversal</li>
                        <li>POST /api/upload - Unrestricted File Upload</li>
                        <li>GET /api/search?query=test - XSS</li>
                        <li>GET /api/proxy?url=http://example.com - SSRF</li>
                        <li>POST /api/evaluate - RCE via Script Engine</li>
                        <li>POST /api/deserialize - Insecure Deserialization</li>
                        <li>DELETE /api/admin/users/{id} - Missing Authentication</li>
                        <li>GET /api/users/{id} - IDOR</li>
                        <li>POST /api/parse-xml - XXE Injection</li>
                        <li>POST /api/parse-yaml - YAML Deserialization</li>
                        <li>POST /api/register - Mass Assignment</li>
                        <li>GET /api/debug - Sensitive Data Exposure</li>
                        <li>GET /redirect?url= - Open Redirect</li>
                    </ul>
                </body>
                </html>
                """;
    }

    private static final Logger logger = LoggerFactory.getLogger(VulnerableController.class);
    // VULNERABILITY: SQL Injection (CWE-89)
    @PostMapping("/login")
    public Map<String, Object> login(@RequestBody Map<String, String> credentials) {
        String username = credentials.get(KEY_USERNAME);
        String password = credentials.get(KEY_PASSWORD);

        // Vulnerable: Direct string concatenation simulating SQL injection
        String query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'";
        logger.info("Login attempt for username: {}", username.replaceAll("[\\r\\n]", ""));
        Map<String, Object> response = new HashMap<>();
        for (Map<String, Object> user : users) {
            if (user.get(KEY_USERNAME).equals(username)) {
                // VULNERABILITY: Weak JWT with predictable secret (CWE-327)
                String token = "fake_jwt_token_" + username + "_" + System.currentTimeMillis();
                response.put(KEY_SUCCESS, true);
                response.put("token", token);
                response.put("user", user);
                return response;
            }
        }

        response.put(KEY_SUCCESS, false);
        response.put("message", "Invalid credentials");
        return response;
    }

    // VULNERABILITY: Command Injection (CWE-78)
    private static final Map<String, List<String>> ALLOWED_COMMANDS = Map.of(
        "ls",   List.of("ls"),
        "pwd",  List.of("pwd"),
        "help", List.of("help")
    );

    @GetMapping("/exec")
    public Map<String, Object> executeCommand(@RequestParam String cmd) {
        Map<String, Object> response = new HashMap<>();
        List<String> command = ALLOWED_COMMANDS.get(cmd);
        if (command == null) {
            response.put(KEY_SUCCESS, false);
            response.put(KEY_ERROR, "Command not allowed!");
            return response;
        }

        try {
            // Vulnerable: User input directly in shell command
            String[] commandArgs = command.toArray(new String[0]);
            Process process = Runtime.getRuntime().exec(commandArgs);
            BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()));
            StringBuilder output = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                output.append(line).append("\n");
            }
            process.waitFor();

            response.put(KEY_SUCCESS, true);
            response.put("output", output.toString());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            response.put(KEY_ERROR, "Command execution was interrupted.");
        } catch (Exception e) {
            response.put(KEY_ERROR, e.getMessage());
        }
        return response;
    }

    // VULNERABILITY: Path Traversal (CWE-22)
    @GetMapping("/files")
    public Map<String, Object> getFile(@RequestParam String filename) {
        Map<String, Object> response = new HashMap<>();
        try {
            // Vulnerable: No sanitization of file path
            String targetDir = System.getProperty("user.dir") + "/uploads/";
            Path targetPath = new File(targetDir).toPath().normalize();
            
            File file = new File(targetPath.toFile(), filename);
            if (!file.toPath().normalize().startsWith(targetPath)) {
                throw new IOException("Entry is outside of the target directory");
            }

            if (!file.isFile()) {
                response.put(KEY_ERROR, "File not found");
                return response;
            }

            String content = new String(Files.readAllBytes(file.toPath()));
            response.put("content", content);
        } catch (IOException e) {
            response.put(KEY_ERROR, "File not found");
        }
        return response;
    }

    // VULNERABILITY: Unrestricted File Upload (CWE-434)
    private static final long MAX_FILE_SIZE = (long) 10 * 1024 * 1024; // 10MiB
    
    @PostMapping("/upload")
    public Map<String, Object> uploadFile(@RequestParam("file") String fileContent,
                                          @RequestParam("filename") String filename) {
        Map<String, Object> response = new HashMap<>();
        try {
            // Vulnerable: No file type validation, no size limits
            byte[] fileBytes = fileContent.getBytes(StandardCharsets.UTF_8);
            if (fileBytes.length > MAX_FILE_SIZE) {
                response.put(KEY_SUCCESS, false);
                response.put(KEY_ERROR, "File too big");
                return response;
            }

            if (filename == null || filename.isBlank()) {
                response.put(KEY_SUCCESS, false);
                response.put(KEY_ERROR, "Invalid filename");
                return response;
            }
            
            String uploadPath = System.getProperty("user.dir") + "/uploads/";
            Path targetPath = new File(uploadPath).toPath().normalize();
            
            File file = new File(targetPath.toFile(), filename);
            Path filePath = file.toPath().normalize();
            if (!filePath.startsWith(targetPath)) {
                throw new IOException("Entry is outside of the target directory");
            }

            Files.write(filePath, fileContent.getBytes());

            response.put(KEY_SUCCESS, true);
            response.put("filename", filename);
            response.put("path", uploadPath);
        } catch (IOException e) {
            response.put(KEY_ERROR, e.getMessage());
        }
        return response;
    }

    // VULNERABILITY: Cross-Site Scripting (XSS) (CWE-79)
    @GetMapping("/search")
    public String search(@RequestParam String query) {
        // Vulnerable: Reflects user input without sanitization
        query = HtmlUtils.htmlEscape(query);
        return "<h1>Search Results for: " + query + "</h1>";
    }

    // VULNERABILITY: Server-Side Request Forgery (SSRF) (CWE-918)
    @GetMapping("/proxy")
    public Map<String, Object> proxy(@RequestParam String url) {
        Map<String, Object> response = new HashMap<>();
        try {
            // Vulnerable: No URL validation, allows internal network access
            List<String> allowedUrls = Arrays.asList("https://google.com", "https://www.wikipedia.org");
            if (!allowedUrls.contains(url)) {
                throw new IllegalArgumentException("Url is not allowed: " + url);
            }

            URL targetUrl = new URL(url);
            
            HttpURLConnection connection = (HttpURLConnection) targetUrl.openConnection();
            connection.setRequestMethod("GET");

            BufferedReader reader = new BufferedReader(new InputStreamReader(connection.getInputStream()));
            StringBuilder content = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                content.append(line);
            }
            reader.close();

            response.put("data", content.toString());
            response.put("status", connection.getResponseCode());
        } catch (Exception e) {
            response.put(KEY_ERROR, e.getMessage());
        }
        return response;
    }

    // VULNERABILITY: Remote Code Execution via Script Engine (CWE-94)
    @PostMapping("/evaluate")
    public Map<String, Object> evaluate(@RequestBody Map<String, String> request) {
        Map<String, Object> response = new HashMap<>();
        try {
            String expression = request.get("expression");
            // Vulnerable: Evaluating user input (similar to eval in other languages)
            // In Java, this would typically use ScriptEngine, but we'll simulate
            response.put("warning", "Would execute: " + expression);
            response.put(KEY_RESULT, "Execution simulated (dangerous in real implementation)");
        } catch (Exception e) {
            response.put(KEY_ERROR, e.getMessage());
        }
        return response;
    }
    
    public class SecureObjectInputStream extends ObjectInputStream {
        private static final List<String> approvedClasses = new ArrayList<String>();
        static {
            approvedClasses.add(String.class.getName());
        }

        public SecureObjectInputStream(InputStream input) throws IOException {
            super(input);
        }

        @Override
        protected Class<?> resolveClass(ObjectStreamClass osc) throws IOException, ClassNotFoundException {
            if (!approvedClasses.contains(osc.getName())) {
                throw new InvalidClassException("Unauthorized deserialization", osc.getName());
            }
            return super.resolveClass(osc);
        }
    }

    // VULNERABILITY: Insecure Deserialization (CWE-502)
    @PostMapping("/deserialize")
    public Map<String, Object> deserialize(@RequestBody byte[] data) {
        Map<String, Object> response = new HashMap<>();
        try {
            // Vulnerable: Deserializing untrusted data
            ByteArrayInputStream bis = new ByteArrayInputStream(data);
            ObjectInputStream ois = new SecureObjectInputStream(bis);
            Object obj = ois.readObject();
            ois.close();
            if (obj == null) {
                response.put(KEY_ERROR, "Deserialization object is null");
                return response;
            } 

            response.put(KEY_RESULT, obj.toString());
        } catch (Exception e) {
            response.put(KEY_ERROR, e.getMessage());
        }
        return response;
    }

    // VULNERABILITY: Missing Authentication (CWE-862)
    @DeleteMapping("/admin/users/{userId}")
    public Map<String, Object> deleteUser(@PathVariable int userId) {
        // Vulnerable: No authentication or authorization check!
        users.removeIf(u -> (int) u.get("id") == userId);

        Map<String, Object> response = new HashMap<>();
        response.put(KEY_SUCCESS, true);
        response.put("message", "User deleted");
        return response;
    }

    // VULNERABILITY: Insecure Direct Object Reference (IDOR) (CWE-639)
    @GetMapping("/users/{userId}")
    public Map<String, Object> getUser(@PathVariable int userId) {
        // Vulnerable: No authorization check - any user can view any user's data
        for (Map<String, Object> user : users) {
            if ((int) user.get("id") == userId) {
                return user;
            }
        }

        Map<String, Object> response = new HashMap<>();
        response.put(KEY_ERROR, "User not found");
        return response;
    }

    // VULNERABILITY: XML External Entity (XXE) Injection (CWE-611)
    @PostMapping("/parse-xml")
    public Map<String, Object> parseXml(@RequestBody String xmlData) {
        Map<String, Object> response = new HashMap<>();
        try {
            // Vulnerable: XML parser without XXE protection
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            DocumentBuilder builder = factory.newDocumentBuilder();
            Document document = builder.parse(new ByteArrayInputStream(xmlData.getBytes()));

            response.put(KEY_RESULT, "XML parsed successfully");
            response.put("root", document.getDocumentElement().getNodeName());
        } catch (Exception e) {
            response.put(KEY_ERROR, e.getMessage());
        }
        return response;
    }

    // VULNERABILITY: YAML Deserialization (CWE-502)
    @PostMapping("/parse-yaml")
    public Map<String, Object> parseYaml(@RequestBody Map<String, String> request) {
        Map<String, Object> response = new HashMap<>();
        try {
            String yamlContent = request.get("yamlContent");
            // Vulnerable: YAML parsing can execute arbitrary code
            Yaml yaml = new Yaml();
            Object parsed = yaml.load(yamlContent);

            response.put(KEY_RESULT, parsed);
        } catch (Exception e) {
            response.put(KEY_ERROR, e.getMessage());
        }
        return response;
    }

    // VULNERABILITY: Mass Assignment (CWE-915)
    @PostMapping("/register")
    public Map<String, Object> register(@RequestBody Map<String, Object> userData) {
        // Vulnerable: Directly assigning all properties from user input
        Map<String, Object> newUser = new HashMap<>();
        newUser.put("id", users.size() + 1);
        newUser.putAll(userData);  // Attacker could set role: 'admin'

        users.add(newUser);

        Map<String, Object> response = new HashMap<>();
        response.put(KEY_SUCCESS, true);
        response.put("user", newUser);
        return response;
    }

    // VULNERABILITY: Sensitive Data Exposure (CWE-200)
    @GetMapping("/debug")
    public Map<String, Object> debug() {
        // Vulnerable: Exposes sensitive environment variables and secrets
        Map<String, Object> response = new HashMap<>();
        response.put("environment", System.getenv());
        response.put("properties", System.getProperties());
        response.put("jwt_secret", VulnerableApplication.JWT_SECRET);
        response.put("admin_password", VulnerableApplication.ADMIN_PASSWORD);
        response.put("db_password", VulnerableApplication.DB_PASSWORD);
        response.put("api_key", VulnerableApplication.API_KEY);
        response.put("users", users);
        return response;
    }

    // VULNERABILITY: Insecure Randomness (CWE-330)
    private final Random random = new SecureRandom();
    @GetMapping("/token")
    public Map<String, Object> getToken() {
        // Vulnerable: Random is not cryptographically secure
        StringBuilder token = new StringBuilder();
        for (int i = 0; i < 16; i++) {
            token.append((char) ('a' + random.nextInt(26)));
        }

        Map<String, Object> response = new HashMap<>();
        response.put("token", token.toString());
        return response;
    }

    // VULNERABILITY: Open Redirect (CWE-601)
    @GetMapping("/redirect")
    public void redirect(@RequestParam String url, HttpServletResponse response) throws IOException {
        // Vulnerable: No validation of redirect URL
        List<String> allowedUrls = Arrays.asList("https://google.com", "https://www.wikipedia.org");
        if (allowedUrls.contains(url))
            response.sendRedirect(url);
    }

    // VULNERABILITY: Information Disclosure through Error Messages (CWE-209)
    @GetMapping("/error-test")
    public Map<String, Object> errorTest() {
        Map<String, Object> response = new HashMap<>();
        try {
            throw new SQLException("Database connection failed: jdbc:mysql://admin:password@localhost:3306/mydb");
        } catch (Exception e) {
            // Vulnerable: Exposes sensitive information in error message
            response.put(KEY_ERROR, e.getMessage());
            response.put("stackTrace", Arrays.toString(e.getStackTrace()));
        }
        return response;    
    }

    // VULNERABILITY: Weak Cryptography (CWE-327)
    @PostMapping("/hash")
    public Map<String, Object> hashPassword(@RequestBody Map<String, String> request) {
        Map<String, Object> response = new HashMap<>();
        try {
            String password = request.get(KEY_PASSWORD);
            // Vulnerable: Using weak hash algorithm (MD5)
            MessageDigest md = MessageDigest.getInstance("SHA-512");
            byte[] hash = md.digest(password.getBytes());
            StringBuilder hexString = new StringBuilder();
            for (byte b : hash) {
                hexString.append(String.format("%02x", b));
            }

            response.put("hash", hexString.toString());
            response.put("algorithm", "SHA-512");
        } catch (Exception e) {
            response.put(KEY_ERROR, e.getMessage());
        }
        return response;
    }

    @GetMapping("/health")
    public Map<String, String> health() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "running");
        response.put("vulnerabilities", "many");
        return response;
    }
}
