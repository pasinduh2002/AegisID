package com.aegisid.auth.audit;

import com.aegisid.auth.user.User;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.UUID;

@Service
public class AuditLogService {
    private final AuditLogRepository logs;

    public AuditLogService(AuditLogRepository logs) {
        this.logs = logs;
    }

    @Transactional
    public void record(AuditEvent event, User user, HttpServletRequest request) {
        String remoteAddress = request.getRemoteAddr();
        String userAgent = request.getHeader("User-Agent");
        logs.save(new AuditLog(user, event, bounded(remoteAddress, 128), bounded(userAgent, 512)));
    }

    @Transactional(readOnly = true)
    public Page<AuditLog> search(AuditEvent event, UUID userId, Instant from, Instant to, Pageable pageable) {
        Specification<AuditLog> spec = (root, query, cb) -> cb.conjunction();
        if (event != null) {
            spec = spec.and((root, query, cb) -> cb.equal(root.get("eventType"), event));
        }
        if (userId != null) {
            spec = spec.and((root, query, cb) -> cb.equal(root.get("user").get("id"), userId));
        }
        if (from != null) {
            spec = spec.and((root, query, cb) -> cb.greaterThanOrEqualTo(root.get("createdAt"), from));
        }
        if (to != null) {
            spec = spec.and((root, query, cb) -> cb.lessThanOrEqualTo(root.get("createdAt"), to));
        }
        return logs.findAll(spec, pageable);
    }

    private static String bounded(String value, int maxLength) {
        return value == null ? null : value.substring(0, Math.min(value.length(), maxLength));
    }
}
