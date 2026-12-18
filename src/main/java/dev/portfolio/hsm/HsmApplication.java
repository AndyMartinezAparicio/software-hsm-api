package dev.portfolio.hsm;

import io.swagger.v3.oas.annotations.OpenAPIDefinition;
import io.swagger.v3.oas.annotations.enums.SecuritySchemeIn;
import io.swagger.v3.oas.annotations.enums.SecuritySchemeType;
import io.swagger.v3.oas.annotations.info.Info;
import io.swagger.v3.oas.annotations.security.SecurityScheme;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
@OpenAPIDefinition(info = @Info(title = "Software HSM", version = "1.0",
        description = "Sign locally computed digests with RSA or ECDSA. Binary fields use Base64."))
@SecurityScheme(name = "apiKey", type = SecuritySchemeType.APIKEY,
        in = SecuritySchemeIn.HEADER, paramName = "X-API-Key")
public class HsmApplication {
    public static void main(String[] args) {
        SpringApplication.run(HsmApplication.class, args);
    }
}
