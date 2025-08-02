
import at.favre.lib.crypto.bcrypt.BCrypt;
import cache.Accounts;
import com.fasterxml.jackson.databind.util.JSONPObject;
import com.google.gson.Gson;
import gg.jte.ContentType;
import gg.jte.TemplateEngine;
import gg.jte.resolve.DirectoryCodeResolver;
import io.javalin.Javalin;
import io.javalin.http.Context;
import io.javalin.rendering.template.JavalinJte;
import middleware.Jwt;
import models.Account;
import org.jetbrains.annotations.NotNull;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.MalformedURLException;
import java.net.URL;
import java.nio.file.Path;
import java.util.Map;

public class Main {
    private static final Logger log = LoggerFactory.getLogger(Main.class);

    public static void main(String[] args) throws IOException {
        Gson gson = new Gson();

        Path path = Path.of("src/main/resources/templates");
        DirectoryCodeResolver resolver = new DirectoryCodeResolver(path);
        TemplateEngine engine = TemplateEngine.create(resolver, ContentType.Html);

        log.info("Starting server...");
        Javalin app = Javalin.create(cfg->{
            cfg.fileRenderer(new JavalinJte(engine));
        }).start(7000);

        Accounts accounts = new Accounts();

        // Public routes
        app.get("/", ctx -> ctx.render("index.jte"));

        // Auth routes
        app.post("/auth/register", ctx -> handleRegister(ctx, accounts));
        app.post("/auth/login", ctx -> handleLogin(ctx, accounts));
        app.post("/auth/refresh", ctx -> handleRefresh(ctx));
        app.post("/auth/logout", ctx -> handleLogout(ctx));

        // Public products route
        HttpURLConnection connection = getProducts();
        byte[] products = connection.getInputStream().readAllBytes();
        app.get("/products", ctx -> ctx.json(new String(products)));

        // Protected routes - require authentication
        app.before("/profile/*", Jwt.authenticate());
        app.get("/profile", ctx -> {
            String userId = Jwt.getCurrentUserId(ctx);
            String username = Jwt.getCurrentUsername(ctx);
            ctx.render("/profile/index.jte",Map.of(
                    "userId", userId,
                    "username", username,
                    "message", "This is your protected profile"
            ));
        });

    }

    private static void handleRegister(Context ctx, Accounts accountService) {
        String username = ctx.formParam("username");
        String password = ctx.formParam("password");

        if (password == null || username == null || password.length() < 6) {
            ctx.status(400).json(Map.of("error", "Invalid username or password (min 6 chars)"));
            return;
        }

        // Check if user already exists
        if (accountService.findByUsername(username) != null) {
            ctx.status(409).json(Map.of("error", "Username already exists"));
            return;
        }

        String hashedPassword = BCrypt.withDefaults().hashToString(12, password.toCharArray());
        Account account = new Account(accountService.getAccounts().size(), username, hashedPassword);
        accountService.addAccount(account);

        Jwt.TokenPair tokens = Jwt.generateTokens(account.getId(), username);

        ctx.json(Map.of(
                "message", "Account created successfully",
                "accessToken", tokens.getAccessToken(),
                "refreshToken", tokens.getRefreshToken()
        ));
    }

    private static void handleLogin(Context ctx, Accounts accountService) {
        String username = ctx.formParam("username");
        String password = ctx.formParam("password");

        if (username == null || password == null) {
            ctx.status(400).json(Map.of("error", "Username and password required"));
            return;
        }

        // Get user from database
        Account user = accountService.findByUsername(username);
        if (user == null) {
            ctx.status(401).json(Map.of("error", "Invalid credentials"));
            return;
        }

        // Verify password against stored hash
        boolean isValidPassword = BCrypt.verifyer()
                .verify(password.toCharArray(), user.getPassword())
                .verified;

        if (!isValidPassword) {
            ctx.status(401).json(Map.of("error", "Invalid credentials"));
            return;
        }

        // Generate tokens with user ID and username
        Jwt.TokenPair tokens = Jwt.generateTokens(user.getId(), user.getUsername());

        ctx.json(Map.of(
                "message", "Login successful",
                "accessToken", tokens.getAccessToken(),
                "refreshToken", tokens.getRefreshToken(),
                "user", Map.of(
                        "id", user.getId(),
                        "username", user.getUsername()
                )
        ));
    }

    private static void handleRefresh(Context ctx) {
        String refreshToken = ctx.formParam("refreshToken");

        if (refreshToken == null) {
            ctx.status(400).json(Map.of("error", "Refresh token required"));
            return;
        }

        String newAccessToken = Jwt.refreshAccessToken(refreshToken);

        if (newAccessToken != null) {
            ctx.json(Map.of(
                    "accessToken", newAccessToken,
                    "message", "Token refreshed successfully"
            ));
        } else {
            ctx.status(401).json(Map.of("error", "Invalid or expired refresh token"));
        }
    }

    private static void handleLogout(Context ctx) {
        String refreshToken = ctx.formParam("refreshToken");

        if (refreshToken != null) {
            boolean revoked = Jwt.revokeRefreshToken(refreshToken);
            if (revoked) {
                ctx.json(Map.of("message", "Logged out successfully"));
            } else {
                ctx.json(Map.of("message", "Token already invalid"));
            }
        } else {
            ctx.json(Map.of("message", "Logged out (no token provided)"));
        }
    }

    @NotNull
    private static HttpURLConnection getProducts() throws IOException {
        HttpURLConnection connection = (HttpURLConnection) new URL("https://fakestoreapi.com/products").openConnection();
        connection.setRequestMethod("GET");
        connection.setRequestProperty("Content-Type", "application/json");
        connection.setRequestProperty("Accept", "application/json");
        connection.setRequestProperty("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36");
        connection.setUseCaches(false);
        connection.setAllowUserInteraction(false);
        connection.setConnectTimeout(3000);
        connection.setReadTimeout(5000);
        connection.setDoOutput(false);
        connection.connect();
        return connection;
    }
}