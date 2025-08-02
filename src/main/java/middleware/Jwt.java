package middleware;

import com.auth0.jwt.JWT;
import com.auth0.jwt.JWTVerifier;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.exceptions.JWTCreationException;
import com.auth0.jwt.exceptions.JWTVerificationException;
import com.auth0.jwt.interfaces.DecodedJWT;
import io.javalin.http.Context;
import io.javalin.http.Handler;
import io.javalin.http.UnauthorizedResponse;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class Jwt {

    // Configuration constants
    private static final String SECRET_KEY = "your-super-secret-key-change-this-in-production";
    private static final String ISSUER = "ecommerce-app";
    private static final long ACCESS_TOKEN_EXPIRY_MINUTES = 15; // 15 minutes
    private static final long REFRESH_TOKEN_EXPIRY_DAYS = 7; // 7 days

    // Algorithm for signing tokens
    private static final Algorithm algorithm = Algorithm.HMAC256(SECRET_KEY);

    // JWT Verifier
    private static final JWTVerifier verifier = JWT.require(algorithm)
            .withIssuer(ISSUER)
            .build();

    // In-memory store for refresh tokens (use Redis in production)
    private static final Map<String, String> refreshTokenStore = new ConcurrentHashMap<>();

    /**
         * Token pair containing access and refresh tokens
         */
    public static class TokenPair {
        private final String accessToken;
        private final String refreshToken;

        public TokenPair(String accessToken, String refreshToken) {
            this.accessToken = accessToken;
            this.refreshToken = refreshToken;
        }

        public String getAccessToken() { return accessToken; }
        public String getRefreshToken() { return refreshToken; }
    }



    /**
     * Generate both access and refresh tokens for a user
     */
    public static TokenPair generateTokens(String userId, String username) {
        try {
            // Generate access token (short-lived)
            String accessToken = JWT.create()
                    .withIssuer(ISSUER)
                    .withSubject(userId)
                    .withClaim("username", username)
                    .withClaim("type", "access")
                    .withIssuedAt(new Date())
                    .withExpiresAt(Date.from(Instant.now().plus(ACCESS_TOKEN_EXPIRY_MINUTES, ChronoUnit.MINUTES)))
                    .sign(algorithm);

            // Generate refresh token (long-lived)
            String refreshToken = JWT.create()
                    .withIssuer(ISSUER)
                    .withSubject(userId)
                    .withClaim("username", username)
                    .withClaim("type", "refresh")
                    .withIssuedAt(new Date())
                    .withExpiresAt(Date.from(Instant.now().plus(REFRESH_TOKEN_EXPIRY_DAYS, ChronoUnit.DAYS)))
                    .sign(algorithm);

            // Store refresh token
            refreshTokenStore.put(refreshToken, userId);

            return new TokenPair(accessToken, refreshToken);

        } catch (JWTCreationException e) {
            throw new RuntimeException("Error creating JWT tokens", e);
        }
    }

    /**
     * Verify and decode a JWT token
     */
    public static DecodedJWT verifyToken(String token) {
        try {
            return verifier.verify(token);
        } catch (JWTVerificationException e) {
            return null;
        }
    }

    /**
     * Refresh access token using refresh token
     */
    public static String refreshAccessToken(String refreshToken) {
        try {
            // Verify refresh token
            DecodedJWT decodedRefreshToken = verifyToken(refreshToken);
            if (decodedRefreshToken == null) {
                return null;
            }

            // Check if it's actually a refresh token
            String tokenType = decodedRefreshToken.getClaim("type").asString();
            if (!"refresh".equals(tokenType)) {
                return null;
            }

            // Check if refresh token exists in store
            String userId = refreshTokenStore.get(refreshToken);
            if (userId == null) {
                return null;
            }

            // Generate new access token
            String username = decodedRefreshToken.getClaim("username").asString();
            return JWT.create()
                    .withIssuer(ISSUER)
                    .withSubject(userId)
                    .withClaim("username", username)
                    .withClaim("type", "access")
                    .withIssuedAt(new Date())
                    .withExpiresAt(Date.from(Instant.now().plus(ACCESS_TOKEN_EXPIRY_MINUTES, ChronoUnit.MINUTES)))
                    .sign(algorithm);

        } catch (JWTCreationException e) {
            return null;
        }
    }

    /**
     * Revoke a refresh token
     */
    public static boolean revokeRefreshToken(String refreshToken) {
        return refreshTokenStore.remove(refreshToken) != null;
    }

    /**
     * Revoke all refresh tokens for a user
     */
    public static void revokeAllUserTokens(String userId) {
        refreshTokenStore.entrySet().removeIf(entry -> userId.equals(entry.getValue()));
    }

    /**
     * Extract token from Authorization header
     */
    private static String extractToken(Context ctx) {
        String authHeader = ctx.header("Authorization");
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            return authHeader.substring(7);
        }
        return null;
    }

    /**
     * Middleware handler to protect routes
     */
    public static Handler authenticate() {
        return ctx -> {
            String token = extractToken(ctx);

            if (token == null) {
                throw new UnauthorizedResponse("Missing authorization token");
            }

            DecodedJWT decodedJWT = verifyToken(token);
            if (decodedJWT == null) {
                throw new UnauthorizedResponse("Invalid or expired token");
            }

            // Check if it's an access token
            String tokenType = decodedJWT.getClaim("type").asString();
            if (!"access".equals(tokenType)) {
                throw new UnauthorizedResponse("Invalid token type");
            }

            // Add user info to context
            ctx.attribute("userId", decodedJWT.getSubject());
            ctx.attribute("username", decodedJWT.getClaim("username").asString());
            ctx.attribute("jwt", decodedJWT);
        };
    }

    /**
     * Optional middleware for routes that can work with or without authentication
     */
    public static Handler optionalAuthenticate() {
        return ctx -> {
            String token = extractToken(ctx);

            if (token != null) {
                DecodedJWT decodedJWT = verifyToken(token);
                if (decodedJWT != null && "access".equals(decodedJWT.getClaim("type").asString())) {
                    ctx.attribute("userId", decodedJWT.getSubject());
                    ctx.attribute("username", decodedJWT.getClaim("username").asString());
                    ctx.attribute("jwt", decodedJWT);
                }
            }
        };
    }

    /**
     * Get current user ID from context
     */
    public static String getCurrentUserId(Context ctx) {
        return ctx.attribute("userId");
    }

    /**
     * Get current username from context
     */
    public static String getCurrentUsername(Context ctx) {
        return ctx.attribute("username");
    }

    /**
     * Check if current request is authenticated
     */
    public static boolean isAuthenticated(Context ctx) {
        return ctx.attribute("userId") != null;
    }

}