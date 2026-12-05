package com.aegisid.auth.api;

import com.aegisid.auth.audit.AuditEvent;
import com.aegisid.auth.audit.AuditLog;
import com.aegisid.auth.audit.AuditLogService;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.UUID;

@RestController
@RequestMapping("/api/admin/audit-logs")
@PreAuthorize("hasRole('ADMIN')")
public class AdminAuditController {
    private final AuditLogService auditLogs;

    public AdminAuditController(AuditLogService auditLogs) {
        this.auditLogs = auditLogs;
    }

    @GetMapping
    public Page<AuditView> list(
            @RequestParam(required = false) AuditEvent event,
            @RequestParam(required = false) UUID userId,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant to,
            Pageable pageable) {
        return auditLogs.search(event, userId, from, to, pageable).map(AuditView::from);
    }

    public record AuditView(UUID id, UUID userId, String event, String sourceIp, String userAgent, Instant timestamp) {
        static AuditView from(AuditLog log) {
            return new AuditView(log.getId(), log.getUser() == null ? null : log.getUser().getId(),
                    log.getEventType().name(), log.getSourceIp(), log.getUserAgent(), log.getCreatedAt());
        }
    }
}
