using System;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace SafeVault
{
    public sealed record VaultUser(
        int Id,
        string Username,
        string Role,
        string PasswordHash,
        string PasswordSalt
    );

    public static class SafeVaultAuthAndXss
    {
        public static (string Hash, string Salt) HashPassword(string password)
        {
            if (string.IsNullOrEmpty(password))
                throw new ArgumentException("Password cannot be empty.", nameof(password));

            byte[] saltBytes = RandomNumberGenerator.GetBytes(16);
            byte[] hashBytes = Rfc2898DeriveBytes.Pbkdf2(
                Encoding.UTF8.GetBytes(password),
                saltBytes,
                100_000,
                HashAlgorithmName.SHA256,
                32
            );

            return (Convert.ToBase64String(hashBytes), Convert.ToBase64String(saltBytes));
        }

        public static bool VerifyPassword(string password, string storedHashBase64, string storedSaltBase64)
        {
            if (string.IsNullOrEmpty(password)) return false;

            byte[] saltBytes = Convert.FromBase64String(storedSaltBase64);
            byte[] expectedHash = Convert.FromBase64String(storedHashBase64);
            byte[] actualHash = Rfc2898DeriveBytes.Pbkdf2(
                Encoding.UTF8.GetBytes(password),
                saltBytes,
                100_000,
                HashAlgorithmName.SHA256,
                32
            );

            return CryptographicOperations.FixedTimeEquals(actualHash, expectedHash);
        }

        public static bool CanAccessAdminVault(VaultUser? user)
        {
            return user is not null && string.Equals(user.Role, "Admin", StringComparison.OrdinalIgnoreCase);
        }

        public static string SanitizeForHtml(string? untrustedInput)
        {
            return WebUtility.HtmlEncode(untrustedInput ?? string.Empty);
        }
    }
}