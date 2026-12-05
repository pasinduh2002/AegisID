package com.aegisid.auth.oauth;

import com.aegisid.auth.audit.AuditEvent;
import com.aegisid.auth.audit.AuditLogService;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.stereotype.Component;

import java.io.IOException;

@Component
public class OAuthFailureHandler implements AuthenticationFailureHandler {
    private final AuditLogService auditLogs;

    public OAuthFailureHandler(AuditLogService auditLogs) {
        this.auditLogs = auditLogs;
    }

    @Override
    public void onAuthenticationFailure(HttpServletRequest request, HttpServletResponse response,
                                        AuthenticationException exception) throws IOException, ServletException {
        auditLogs.record(AuditEvent.LOGIN_FAILED, null, request);
        response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "OAuth authentication failed");
    }
}
