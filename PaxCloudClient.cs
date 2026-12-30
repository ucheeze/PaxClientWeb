using System.Buffers.Text;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace RandDPOS.Dejavoo.Usb.Poc;

internal sealed class PaxCloudClient(HttpClient http)
{
    private const string Endpoint = "https://terminalstest.cybersource.com/v1/cloud/transactions/async";

    public async Task<(HttpStatusCode Status, Guid? InteractionId)> SubmitAsync(
        string merchantId, string keyId, string p12Path, string password,
        string serial, string reference, decimal amount)
    {
        using var certificate = X509CertificateLoader.LoadPkcs12FromFile(
            p12Path, password, X509KeyStorageFlags.EphemeralKeySet);
        using var rsa = certificate.GetRSAPrivateKey()
            ?? throw new CryptographicException("The P12 certificate needs an RSA private key.");

        using var request = new HttpRequestMessage(HttpMethod.Post, Endpoint);
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer", CreateToken(rsa, merchantId, keyId, DateTimeOffset.UtcNow));


        request.Content = JsonContent.Create(new
        {
            serialNumber = serial,
            request = new
            {
                type = "PaymentRequest",
                merchantReferenceCode = reference,
                amountDetails = new { amount = amount.ToString("0.00", CultureInfo.InvariantCulture), currency = "USD" }
            }
        });


        using var response = await http.SendAsync(request);
        if (!response.IsSuccessStatusCode) return (response.StatusCode, null);

        try
        {
            await using var body = await response.Content.ReadAsStreamAsync();
            using var json = await JsonDocument.ParseAsync(body);
            var root = json.RootElement;
            if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("interactionId", out var id) &&
                id.ValueKind == JsonValueKind.String && id.TryGetGuid(out var interactionId))
            {
                return (response.StatusCode, interactionId);
            }
        }
        catch (JsonException)
        {
            // Retain the HTTP status even if the service returns an unexpected body.
        }

        return (response.StatusCode, null);
    }


    private static string CreateToken(RSA rsa, string merchantId, string keyId, DateTimeOffset now)
    {
        var header = new Dictionary<string, string>
        {
            ["alg"] = "RS256",
            ["kid"] = keyId,
            ["typ"] = "JWT",
            ["v-c-merchant-id"] = merchantId
        };
        // Match the MerchantE terminal sample's claims, including its empty digest.
        var payload = new { iat = now.ToUnixTimeSeconds(), exp = now.AddMinutes(5).ToUnixTimeSeconds(), digest = "" };
        return SignToken(rsa, header, payload);
    }

    private static string SignToken(RSA rsa, object header, object payload)
    {
        string signingInput = $"{Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(header))}." +
            Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(payload));
        byte[] signature = rsa.SignData(Encoding.ASCII.GetBytes(signingInput), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return $"{signingInput}.{Base64Url.EncodeToString(signature)}";
    }
}
