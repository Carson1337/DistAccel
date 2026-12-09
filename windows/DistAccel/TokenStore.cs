using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace DistAccel;

public sealed record SavedSession(string Token, string Username);

/// <summary>登入資訊用 Windows DPAPI 加密，只有這個 Windows 使用者能解開。</summary>
public static class TokenStore
{
    private static readonly string Dir =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DistAccel");
    private static readonly string FilePath = Path.Combine(Dir, "session.bin");

    public static void Save(string token, string username)
    {
        Directory.CreateDirectory(Dir);
        var json = JsonSerializer.SerializeToUtf8Bytes(new SavedSession(token, username));
        var protectedBytes = ProtectedData.Protect(json, null, DataProtectionScope.CurrentUser);
        File.WriteAllBytes(FilePath, protectedBytes);
    }

    public static SavedSession? Load()
    {
        try
        {
            if (!File.Exists(FilePath)) return null;
            var bytes = ProtectedData.Unprotect(File.ReadAllBytes(FilePath), null, DataProtectionScope.CurrentUser);
            return JsonSerializer.Deserialize<SavedSession>(Encoding.UTF8.GetString(bytes));
        }
        catch
        {
            Clear();
            return null;
        }
    }

    public static void Clear()
    {
        try { File.Delete(FilePath); } catch { /* 忽略 */ }
    }
}
