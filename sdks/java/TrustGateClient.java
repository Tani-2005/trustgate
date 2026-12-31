package in.trustgate.client;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * Thin, zero-dependency fail-closed TrustGate client for Java / Finacle / Spring Boot CBS modules.
 *
 * <p>Invariant: No CBS module stores its own consent boolean. Any timeout, network failure,
 * or HTTP 5xx response fails closed with {@code allowed = false}.</p>
 */
public final class TrustGateClient {

    public record CheckResult(boolean allowed, int httpStatus, String rawJson, String failClosedReason) {
        public static CheckResult failClosed(int status, String reason) {
            String json = "{\"allowed\":false,\"basis\":\"consent\",\"consent_id\":null,"
                + "\"notice_version\":null,\"reason\":\"" + reason + "\","
                + "\"checked_at\":\"" + Instant.now() + "\"}";
            return new CheckResult(false, status, json, reason);
        }
    }

    private final HttpClient httpClient;
    private final String baseUrl;
    private final String tenantId;
    private final String bearerToken;
    private final Duration hotPathTimeout;

    public TrustGateClient(String baseUrl, String tenantId, String bearerToken, Duration hotPathTimeout) {
        this.baseUrl = Objects.requireNonNull(baseUrl, "baseUrl").replaceAll("/+$", "");
        this.tenantId = Objects.requireNonNull(tenantId, "tenantId").trim();
        if (this.tenantId.isEmpty()) {
            throw new IllegalArgumentException("tenantId must not be blank");
        }
        this.bearerToken = (bearerToken == null || bearerToken.isBlank()) ? null : bearerToken.trim();
        this.hotPathTimeout = (hotPathTimeout == null) ? Duration.ofMillis(250) : hotPathTimeout;
        this.httpClient = HttpClient.newBuilder()
            .connectTimeout(this.hotPathTimeout)
            .build();
    }

    public TrustGateClient(String baseUrl, String tenantId) {
        this(baseUrl, tenantId, null, Duration.ofMillis(250));
    }

    /**
     * Hot-path enforcement gate (GET /v1/consents/check).
     * Always fails closed ({@code allowed = false}) on timeout, error, or HTTP 5xx.
     */
    public CheckResult checkConsent(String principalId, String purposeCode) {
        String url = baseUrl + "/v1/consents/check"
            + "?principal=" + enc(principalId)
            + "&purpose=" + enc(purposeCode);

        HttpRequest req = baseRequest(url, null)
            .timeout(hotPathTimeout)
            .GET()
            .build();

        try {
            HttpResponse<String> res = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
            String body = res.body() == null ? "" : res.body();
            if (res.statusCode() == 200) {
                boolean allowed = body.replaceAll("\\s+", "").contains("\"allowed\":true");
                return new CheckResult(allowed, 200, body, null);
            }
            if (res.statusCode() == 503) {
                return new CheckResult(false, 503, body, "service_unavailable");
            }
            return CheckResult.failClosed(res.statusCode(), "http_" + res.statusCode());
        } catch (HttpTimeoutException e) {
            return CheckResult.failClosed(503, "timeout_fail_closed");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return CheckResult.failClosed(503, "interrupted_fail_closed");
        } catch (Exception e) {
            return CheckResult.failClosed(503, "service_unavailable");
        }
    }

    /**
     * Withdraws an active consent (POST /v1/consents/{id}/withdraw) with an automatic Idempotency-Key.
     */
    public HttpResponse<String> withdrawConsent(String consentId, String actor, String reason, String idempotencyKey)
            throws Exception {
        String url = baseUrl + "/v1/consents/" + enc(consentId) + "/withdraw";
        String key = (idempotencyKey == null || idempotencyKey.isBlank())
            ? UUID.randomUUID().toString()
            : idempotencyKey;
        String safeReason = (reason == null) ? "" : reason.replace("\"", "\\\"");
        String safeActor = actor.replace("\"", "\\\"");
        String payload = "{\"actor\":\"" + safeActor + "\",\"reason\":\"" + safeReason + "\"}";

        HttpRequest req = baseRequest(url, key)
            .timeout(Duration.ofSeconds(5))
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(payload, StandardCharsets.UTF_8))
            .build();

        return httpClient.send(req, HttpResponse.BodyHandlers.ofString());
    }

    /**
     * Verifies the tenant's canonical SHA-256 audit hash chain (GET /v1/audit/verify).
     */
    public HttpResponse<String> verifyAuditChain() throws Exception {
        HttpRequest req = baseRequest(baseUrl + "/v1/audit/verify", null)
            .timeout(Duration.ofSeconds(5))
            .GET()
            .build();
        return httpClient.send(req, HttpResponse.BodyHandlers.ofString());
    }

    private HttpRequest.Builder baseRequest(String url, String idempotencyKey) {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
            .uri(URI.create(url))
            .header("X-Tenant-Id", tenantId);
        if (bearerToken != null) {
            builder.header("Authorization", "Bearer " + bearerToken);
        }
        if (idempotencyKey != null) {
            builder.header("Idempotency-Key", idempotencyKey);
        }
        return builder;
    }

    private static String enc(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
