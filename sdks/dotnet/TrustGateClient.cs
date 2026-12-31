using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace TrustGate.Client;

public sealed record ConsentCheckResult(
    [property: JsonPropertyName("allowed")] bool Allowed,
    [property: JsonPropertyName("basis")] string Basis,
    [property: JsonPropertyName("consent_id")] string? ConsentId,
    [property: JsonPropertyName("notice_version")] string? NoticeVersion,
    [property: JsonPropertyName("reason")] string? Reason,
    [property: JsonPropertyName("checked_at")] string CheckedAt
);

public sealed record TrustGateClientOptions(
    string BaseUrl,
    string TenantId,
    string? BearerToken = null,
    TimeSpan? HotPathTimeout = null
);

/// <summary>
/// Thin, zero-dependency fail-closed TrustGate client for .NET Core Banking Systems (CBS).
/// Invariant: Never stores consent booleans locally; any timeout, network error,
/// or 5xx response fails closed with Allowed = false (reason = "service_unavailable").
/// </summary>
public sealed class TrustGateClient
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
    };

    private readonly HttpClient _http;
    private readonly string _baseUrl;
    private readonly string _tenantId;
    private readonly string? _bearerToken;
    private readonly TimeSpan _hotPathTimeout;

    public TrustGateClient(HttpClient httpClient, TrustGateClientOptions options)
    {
        if (string.IsNullOrWhiteSpace(options.BaseUrl))
            throw new ArgumentException("BaseUrl is required.", nameof(options));
        if (string.IsNullOrWhiteSpace(options.TenantId))
            throw new ArgumentException("TenantId is required.", nameof(options));

        _http = httpClient;
        _baseUrl = options.BaseUrl.TrimEnd('/');
        _tenantId = options.TenantId.Trim();
        _bearerToken = string.IsNullOrWhiteSpace(options.BearerToken) ? null : options.BearerToken.Trim();
        _hotPathTimeout = options.HotPathTimeout ?? TimeSpan.FromMilliseconds(250);
    }

    /// <summary>
    /// Hot-path enforcement gate (GET /v1/consents/check).
    /// Always fails closed (Allowed = false) on timeout, connectivity failure, or HTTP 5xx.
    /// </summary>
    public async Task<ConsentCheckResult> CheckConsentAsync(
        string principalId,
        string purposeCode,
        CancellationToken cancellationToken = default)
    {
        var url = $"{_baseUrl}/v1/consents/check" +
                  $"?principal={Uri.EscapeDataString(principalId)}" +
                  $"&purpose={Uri.EscapeDataString(purposeCode)}";

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(_hotPathTimeout);

        try
        {
            using var req = CreateRequest(HttpMethod.Get, url, idempotencyKey: null);
            using var res = await _http.SendAsync(req, timeoutCts.Token).ConfigureAwait(false);
            var body = await res.Content.ReadAsStringAsync(timeoutCts.Token).ConfigureAwait(false);

            if ((res.IsSuccessStatusCode || (int)res.StatusCode == 503) && !string.IsNullOrWhiteSpace(body))
            {
                var parsed = JsonSerializer.Deserialize<ConsentCheckResult>(body, JsonOptions);
                if (parsed is not null)
                    return parsed;
            }

            return FailClosed((int)res.StatusCode == 503 ? "service_unavailable" : $"http_{(int)res.StatusCode}");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return FailClosed("timeout_fail_closed");
        }
        catch (HttpRequestException)
        {
            return FailClosed("service_unavailable");
        }
        catch (JsonException)
        {
            return FailClosed("invalid_response_fail_closed");
        }
    }

    /// <summary>
    /// Withdraws an active consent (POST /v1/consents/{id}/withdraw) with an automatic Idempotency-Key.
    /// </summary>
    public async Task<string> WithdrawConsentAsync(
        string consentId,
        string actor,
        string? reason = null,
        string? idempotencyKey = null,
        CancellationToken cancellationToken = default)
    {
        var url = $"{_baseUrl}/v1/consents/{Uri.EscapeDataString(consentId)}/withdraw";
        var key = string.IsNullOrWhiteSpace(idempotencyKey) ? Guid.NewGuid().ToString("N") : idempotencyKey;
        var payload = JsonSerializer.Serialize(new { actor, reason });

        using var req = CreateRequest(HttpMethod.Post, url, key);
        req.Content = new StringContent(payload, Encoding.UTF8, "application/json");
        using var res = await _http.SendAsync(req, cancellationToken).ConfigureAwait(false);
        var body = await res.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        res.EnsureSuccessStatusCode();
        return body;
    }

    /// <summary>
    /// Verifies the tenant's canonical SHA-256 audit hash chain (GET /v1/audit/verify).
    /// </summary>
    public async Task<string> VerifyAuditChainAsync(CancellationToken cancellationToken = default)
    {
        using var req = CreateRequest(HttpMethod.Get, $"{_baseUrl}/v1/audit/verify", idempotencyKey: null);
        using var res = await _http.SendAsync(req, cancellationToken).ConfigureAwait(false);
        var body = await res.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        res.EnsureSuccessStatusCode();
        return body;
    }

    private HttpRequestMessage CreateRequest(HttpMethod method, string url, string? idempotencyKey)
    {
        var req = new HttpRequestMessage(method, url);
        req.Headers.Add("X-Tenant-Id", _tenantId);
        if (!string.IsNullOrEmpty(_bearerToken))
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _bearerToken);
        if (!string.IsNullOrEmpty(idempotencyKey))
            req.Headers.Add("Idempotency-Key", idempotencyKey);
        return req;
    }

    private static ConsentCheckResult FailClosed(string reason) => new(
        Allowed: false,
        Basis: "consent",
        ConsentId: null,
        NoticeVersion: null,
        Reason: reason,
        CheckedAt: DateTimeOffset.UtcNow.ToString("O")
    );
}
