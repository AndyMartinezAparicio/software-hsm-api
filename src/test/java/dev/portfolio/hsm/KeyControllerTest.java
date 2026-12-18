package dev.portfolio.hsm;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.nio.file.Path;
import java.util.UUID;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@DirtiesContext
class KeyControllerTest {
    @TempDir static Path directory;
    private static final String API_KEY = UUID.randomUUID().toString();
    private static final String PASSWORD = UUID.randomUUID().toString();

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("hsm.path", () -> directory.resolve("http.p12").toString());
        registry.add("HSM_API_KEY", () -> API_KEY);
        registry.add("HSM_STORE_PASSWORD", () -> PASSWORD);
    }

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;

    @Test
    void authenticatedSigningFlow() throws Exception {
        mvc.perform(get("/api/keys")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/keys").header("X-API-Key", "wrong")).andExpect(status().isUnauthorized());
        mvc.perform(get("/v3/api-docs")).andExpect(status().isOk())
                .andExpect(jsonPath("$.components.securitySchemes.apiKey.name").value("X-API-Key"));
        String created = mvc.perform(post("/api/keys").header("X-API-Key", API_KEY)
                        .contentType("application/json").content("""
                            {"alias":"demo","algorithm":"EC","keySize":256}
                            """))
                .andExpect(status().isCreated()).andExpect(jsonPath("$.encryptedPrivateKey").doesNotExist())
                .andReturn().getResponse().getContentAsString();
        String path = "/api/keys/" + json.readTree(created).get("id").asText();
        var request = json.createObjectNode().put("algorithm", "SHA256withECDSA").put("hash", new byte[32]);
        String signed = mvc.perform(post(path + "/sign").header("X-API-Key", API_KEY)
                        .contentType("application/json").content(request.toString()))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        request.put("signature", json.readTree(signed).get("signature").asText());
        mvc.perform(post(path + "/verify").header("X-API-Key", API_KEY)
                        .contentType("application/json").content(request.toString()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.valid").value(true));
        mvc.perform(post(path + "/sign").header("X-API-Key", API_KEY)
                        .contentType("application/json").content("{}"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("Invalid request"));
    }
}
