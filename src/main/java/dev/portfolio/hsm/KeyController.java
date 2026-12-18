package dev.portfolio.hsm;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.*;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/keys")
@SecurityRequirement(name = "apiKey")
@Tag(name = "Keys", description = "Key lifecycle and digest signing")
public class KeyController {
    private final KeyService keys;

    KeyController(KeyService keys) {
        this.keys = keys;
    }

    public record Create(@Schema(example = "demo") String alias,
                         @Schema(example = "EC", allowableValues = {"RSA", "EC"}) String algorithm,
                         @Schema(example = "256", description = "RSA 3072/4096, EC 256/384") int keySize) {}
    public record Sign(@Schema(example = "SHA256withECDSA") String algorithm,
                       @Schema(example = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=") byte[] hash) {}
    public record Verify(@Schema(example = "SHA256withECDSA") String algorithm,
                         @Schema(example = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=") byte[] hash,
                         @Schema(description = "Base64 signature returned by /sign") byte[] signature) {}
    public record Signed(@Schema(description = "Base64 signature (DER for ECDSA)") byte[] signature) {}
    public record Verification(boolean valid) {}

    @Operation(summary = "Create a key pair")
    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public KeyInfo create(@RequestBody Create request) throws GeneralSecurityException, IOException {
        return keys.create(request.alias(), request.algorithm(), request.keySize());
    }

    @Operation(summary = "List every key version")
    @GetMapping
    public List<KeyInfo> list() {
        return keys.list();
    }

    @Operation(summary = "Get key metadata")
    @GetMapping("/{id}")
    public KeyInfo metadata(@PathVariable UUID id) {
        return keys.find(id).info();
    }

    @Operation(summary = "Get the active version of an alias")
    @GetMapping("/alias/{alias}")
    public KeyInfo byAlias(@PathVariable String alias) {
        return keys.byAlias(alias);
    }

    @Operation(summary = "Export the public key as PEM")
    @GetMapping(value = "/{id}/public-key", produces = MediaType.TEXT_PLAIN_VALUE)
    public String publicKey(@PathVariable UUID id) {
        String body = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(keys.find(id).publicKey());
        return "-----BEGIN PUBLIC KEY-----\n" + body + "\n-----END PUBLIC KEY-----\n";
    }

    @Operation(summary = "Rotate: new version, previous one revoked")
    @PostMapping("/{id}/rotate")
    public KeyInfo rotate(@PathVariable UUID id) throws GeneralSecurityException, IOException {
        return keys.rotate(id);
    }

    @Operation(summary = "Destroy a key version")
    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void destroy(@PathVariable UUID id) throws GeneralSecurityException, IOException {
        keys.destroy(id);
    }

    @Operation(summary = "Sign a client-side digest")
    @PostMapping("/{id}/sign")
    public Signed sign(@PathVariable UUID id, @RequestBody Sign request) throws GeneralSecurityException {
        return new Signed(keys.sign(id, request.algorithm(), request.hash()));
    }

    @Operation(summary = "Verify a signature")
    @PostMapping("/{id}/verify")
    public Verification verify(@PathVariable UUID id, @RequestBody Verify request) throws GeneralSecurityException {
        return new Verification(keys.verify(id, request.algorithm(), request.hash(), request.signature()));
    }
}
