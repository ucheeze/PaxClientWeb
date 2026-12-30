// Web test client for PaxCloudClient.cs, which is the client's own code, unchanged.
// The page asks for the values, then shows exactly what that code sends and what Cybersource replies.

using System.Buffers.Text;
using System.Globalization;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using RandDPOS.Dejavoo.Usb.Poc;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls("http://localhost:5200"); // this computer only
var app = builder.Build();

// Refuse other websites and renamed addresses: this page can start payments.
app.Use(async (ctx, next) =>
{
    var origin = ctx.Request.Headers.Origin.ToString();
    if (ctx.Request.Host.Host is not ("localhost" or "127.0.0.1") || (origin != "" && origin != $"http://{ctx.Request.Host}"))
    {
        ctx.Response.StatusCode = 403;
        return;
    }
    ctx.Response.Headers.XFrameOptions = "DENY";
    ctx.Response.Headers.CacheControl = "no-store";
    await next();
});
app.UseDefaultFiles();
app.UseStaticFiles();

app.MapPost("/run", async (HttpRequest http) =>
{
    if (!http.HasFormContentType) return Bad("Send the details as a form.");
    var form = await http.ReadFormAsync();
    // Passed on exactly as typed, so a stray space shows up here just as it would in the client's app
    string merchantId = form["merchantId"].ToString(), keyId = form["keyId"].ToString(), serial = form["serial"].ToString(), password = form["password"].ToString();
    var isSale = form["action"] == "sale";
    var amount = 1.00m;
    if (isSale && (!decimal.TryParse(form["amount"], NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out amount) || amount <= 0))
        return Bad("Enter an amount such as 1.00.");
    if (form.Files["p12"] is not { Length: > 0 and < 1_000_000 } file) return Bad("Choose the P12 file.");

    // The client's code reads the P12 from a path, so it goes in a temporary file that is deleted straight after.
    var p12Path = Path.GetTempFileName();
    try
    {
        await using (var target = File.Create(p12Path)) await file.CopyToAsync(target);

        object values;
        try { values = Compare(p12Path, password, merchantId, keyId); }
        catch (CryptographicException) { return Bad("The P12 could not be opened. Check the password and that you chose the right file."); }

        var reference = Guid.NewGuid().ToString("N");
        var recorder = new Recorder(isSale ? null : serial);
        using var httpClient = new HttpClient(recorder);
        int? status = null; Guid? interactionId = null; string? error = null;
        try
        {
            var result = await new PaxCloudClient(httpClient) // the client's class
                .SubmitAsync(merchantId, keyId, p12Path, password, serial, reference, amount);
            (status, interactionId) = ((int)result.Status, result.InteractionId);
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException) { error = $"{e.Message} {e.InnerException?.Message}".Trim(); }
        catch (Exception e) when (e is CryptographicException or FormatException) { error = e.Message; }

        return Results.Ok(new { values, sale = isSale, status, interactionId, error, reference = isSale ? reference : null, request = recorder.Request, jwt = recorder.Jwt, response = recorder.Response, body = recorder.Body });
    }
    finally { File.Delete(p12Path); }
});

app.Run();

static IResult Bad(string error) => Results.BadRequest(new { error });

static object Compare(string p12Path, string password, string merchantId, string keyId)
{
    using var certificate = X509CertificateLoader.LoadPkcs12FromFile(p12Path, password, X509KeyStorageFlags.EphemeralKeySet);
    string? InSubject(string oid) => certificate.SubjectName.EnumerateRelativeDistinguishedNames()
        .Where(p => !p.HasMultipleElements && p.GetSingleElementType().Value == oid).Select(p => p.GetSingleElementValue()).FirstOrDefault();
    string? p12Key = InSubject("2.5.4.5"), p12Merchant = InSubject("2.5.4.3");
    return new
    {
        merchantId, p12Merchant, merchantMatches = merchantId == p12Merchant,
        keyId, p12Key, keyMatches = keyId == p12Key,
        expires = certificate.NotAfter.ToString("yyyy-MM-dd"),
        fileHash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(p12Path)))[..12],
        utcNow = DateTimeOffset.UtcNow.ToString("u"),
    };
}

/// <summary>
/// Sits below the client's code and records the request and reply. The token's signature is hidden, so the output is safe to share.
/// For a check, it swaps the sale for a read-only lookup. The address and token stay exactly as the client's code made them.
/// </summary>
sealed class Recorder(string? lookupSerial) : DelegatingHandler(new SocketsHttpHandler { ActivityHeadersPropagator = null })
{
    public string? Request { get; private set; }
    public string? Jwt { get; private set; }
    public string? Response { get; private set; }
    public string? Body { get; private set; }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        if (lookupSerial is not null)
            request.Content = JsonContent.Create(new { serialNumber = lookupSerial, request = new { type = "TransactionLookupRequest", idType = "TRANSACTION_ID", id = Guid.NewGuid().ToString("N") } });

        var token = request.Headers.Authorization!.Parameter!.Split('.');
        Jwt = $"Header: {Decode(token[0])}\nClaims: {Decode(token[1])}";
        Request = $"{request.Method} {request.RequestUri}\nAuthorization: Bearer {token[0]}.{token[1]}.<signature hidden>\nContent-Type: {request.Content!.Headers.ContentType}\n\n{await request.Content.ReadAsStringAsync(ct)}";

        var response = await base.SendAsync(request, ct);
        await response.Content.LoadIntoBufferAsync(ct); // so the client's code can still read it
        Body = await response.Content.ReadAsStringAsync(ct);
        var headers = response.Headers.Concat(response.Content.Headers).Select(h => $"{h.Key}: {string.Join(", ", h.Value)}");
        Response = $"HTTP {(int)response.StatusCode} {response.ReasonPhrase}\n{string.Join("\n", headers)}\n\n{Body}";
        return response;
    }

    private static string Decode(string part) => Encoding.UTF8.GetString(Base64Url.DecodeFromChars(part));
}
