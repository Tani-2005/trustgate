# TrustGate Thin CBS Client SDKs (`.NET` & Java)

Zero-dependency fail-closed adapters aligned with `openapi.yaml`. Both clients follow the single-source-of-truth invariant: **no CBS module stores its own consent boolean**, and any timeout, error, or HTTP `503` fails closed (`allowed: false`).

## `.NET 8+` (`sdks/dotnet/`)

```csharp
using TrustGate.Client;

var client = new TrustGateClient(new HttpClient(), new TrustGateClientOptions(
    BaseUrl: "https://trustgate.bank.internal",
    TenantId: "bank-001",
    BearerToken: jwtFromIdp,
    HotPathTimeout: TimeSpan.FromMilliseconds(250)
));

var decision = await client.CheckConsentAsync("100234", "MARKETING_WHATSAPP");
if (!decision.Allowed)
{
    return; // Fail-closed: do not send message
}
```

## Java 17+ (`sdks/java/`)

```java
import in.trustgate.client.TrustGateClient;
import java.time.Duration;

var client = new TrustGateClient(
    "https://trustgate.bank.internal",
    "bank-001",
    jwtFromIdp,
    Duration.ofMillis(250)
);

var decision = client.checkConsent("100234", "MARKETING_WHATSAPP");
if (!decision.allowed()) {
    return; // Fail-closed: do not send message
}
```

Both clients automatically attach `X-Tenant-Id` on every request and generate a unique `Idempotency-Key` on mutations (`withdrawConsent`).
