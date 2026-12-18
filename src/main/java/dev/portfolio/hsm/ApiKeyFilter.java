package dev.portfolio.hsm;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

@Component
class ApiKeyFilter extends OncePerRequestFilter {
    private final byte[] expected;

    ApiKeyFilter(@Value("${HSM_API_KEY}") String apiKey) {
        if (!apiKey.matches("[!-~]{32,256}")) {
            throw new IllegalStateException("Set a random API key of 32–256 printable ASCII characters");
        }
        expected = apiKey.getBytes(StandardCharsets.US_ASCII);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        String path = request.getRequestURI();
        boolean docs = "GET".equals(request.getMethod()) && (path.equals("/swagger-ui.html")
                || path.matches("/swagger-ui/[a-zA-Z0-9_-]+(?:[.][a-zA-Z0-9_-]+)*")
                || path.equals("/v3/api-docs")
                || path.equals("/v3/api-docs/swagger-config"));
        String key = request.getHeader("X-API-Key");
        if (!docs && (key == null || !MessageDigest.isEqual(expected, key.getBytes(StandardCharsets.UTF_8)))) {
            response.sendError(401);
            return;
        }
        chain.doFilter(request, response);
    }
}
