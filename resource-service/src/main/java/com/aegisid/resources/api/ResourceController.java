package com.aegisid.resources.api;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/resources")
public class ResourceController {
    @GetMapping("/public")
    public Map<String, String> publicResource() {
        return Map.of("message", "This resource is public");
    }

    @GetMapping("/user")
    @PreAuthorize("hasAnyRole('USER', 'MANAGER', 'ADMIN')")
    public Map<String, String> userResource() {
        return Map.of("message", "You have an authenticated user role");
    }

    @GetMapping("/manager")
    @PreAuthorize("hasAnyRole('MANAGER', 'ADMIN')")
    public Map<String, String> managerResource() {
        return Map.of("message", "You have a manager role");
    }

    @GetMapping("/admin")
    @PreAuthorize("hasRole('ADMIN')")
    public Map<String, String> adminResource() {
        return Map.of("message", "You have an administrator role");
    }
}
