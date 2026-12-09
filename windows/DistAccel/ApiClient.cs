using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace DistAccel;

public sealed class ApiException : Exception
{
    public int Status { get; }
    public ApiException(int status, string message) : base(message) => Status = status;
}

public sealed record LoginResponse(
    [property: JsonPropertyName("token")] string Token,
    [property: JsonPropertyName("username")] string Username);

public sealed record ConfigResponse(
    [property: JsonPropertyName("username")] string Username,
    [property: JsonPropertyName("proxy_name")] string ProxyName,
    [property: JsonPropertyName("server")] string Server,
    [property: JsonPropertyName("port")] int Port,
    [property: JsonPropertyName("processes")] List<string> Processes,
    [property: JsonPropertyName("yaml")] string Yaml);

public sealed class ApiClient
{
    // 後台網址；測試時可用環境變數 DISTACCEL_API 改掉
    private static readonly string BaseUrl =
        (Environment.GetEnvironmentVariable("DISTACCEL_API") ?? "https://gapi.dist.gg").TrimEnd('/');

    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(12) };

    public async Task<LoginResponse> LoginAsync(string username, string password)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, $"{BaseUrl}/api/login")
        {
            Content = JsonContent.Create(new { username, password }),
        };
        return await SendAsync<LoginResponse>(req);
    }

    public async Task<ConfigResponse> GetConfigAsync(string token)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, $"{BaseUrl}/api/config");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return await SendAsync<ConfigResponse>(req);
    }

    public async Task LogoutAsync(string token)
    {
        try
        {
            var req = new HttpRequestMessage(HttpMethod.Post, $"{BaseUrl}/api/logout");
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            using var _ = await _http.SendAsync(req);
        }
        catch
        {
            // 登出失敗不影響本機清除
        }
    }

    private async Task<T> SendAsync<T>(HttpRequestMessage req)
    {
        HttpResponseMessage resp;
        try
        {
            resp = await _http.SendAsync(req);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            throw new ApiException(0, "無法連線到伺服器，請檢查網路後再試");
        }

        using (resp)
        {
            if (!resp.IsSuccessStatusCode)
            {
                var status = (int)resp.StatusCode;
                string? detail = null;
                try
                {
                    using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
                    if (doc.RootElement.TryGetProperty("detail", out var d) && d.ValueKind == JsonValueKind.String)
                        detail = d.GetString();
                }
                catch
                {
                    // 不是 JSON 就用預設訊息
                }
                throw new ApiException(status, detail ?? $"伺服器錯誤（{status}）");
            }

            var result = await resp.Content.ReadFromJsonAsync<T>();
            return result ?? throw new ApiException(0, "伺服器回應格式錯誤");
        }
    }
}
