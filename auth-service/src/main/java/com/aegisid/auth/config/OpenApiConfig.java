package com.aegisid.auth.config;

import io.swagger.v3.oas.annotations.OpenAPIDefinition;
import io.swagger.v3.oas.annotations.info.Info;
import org.springframework.context.annotation.Configuration;

@Configuration
@OpenAPIDefinition(info = @Info(title = "AegisID Authentication API", version = "v1",
        description = "Enterprise identity, authentication, and access management endpoints"))
public class OpenApiConfig {
}
