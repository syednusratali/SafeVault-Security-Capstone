using System;
using System.Diagnostics;

namespace SafeVault
{
    public static class SecurityTests
    {
        public static void RunAllChecks()
        {
            // 1. Input validation & SQL injection string check
            Debug.Assert(SafeVaultSecurity.IsValidUsername("alice_01"), "Valid username should pass");
            Debug.Assert(!SafeVaultSecurity.IsValidUsername("' OR '1'='1"), "SQLi payload should fail username validation");
            Debug.Assert(SafeVaultSecurity.IsValidEmail("alice@example.com"), "Valid email should pass");
            Debug.Assert(!SafeVaultSecurity.IsValidEmail("not-an-email"), "Invalid email should fail validation");
            Debug.Assert(SafeVaultSecurity.IsValidRole("Admin"), "Admin role should be allowed");
            Debug.Assert(!SafeVaultSecurity.IsValidRole("SuperRoot"), "Unknown role should be rejected");

            // 2. Password hashing & verification
            var (hash, salt) = SafeVaultAuthAndXss.HashPassword("StrongPass#123");
            Debug.Assert(SafeVaultAuthAndXss.VerifyPassword("StrongPass#123", hash, salt), "Matching password should verify");
            Debug.Assert(!SafeVaultAuthAndXss.VerifyPassword("WrongPass", hash, salt), "Wrong password should fail verification");

            // 3. Role-based access control (RBAC)
            var adminUser = new VaultUser(1, "admin_user", "Admin", hash, salt);
            var regularUser = new VaultUser(2, "alice_01", "User", hash, salt);
            Debug.Assert(SafeVaultAuthAndXss.CanAccessAdminVault(adminUser), "Admin should access admin vault");
            Debug.Assert(!SafeVaultAuthAndXss.CanAccessAdminVault(regularUser), "Standard user must not access admin vault");

            // 4. XSS sanitization
            string encoded = SafeVaultAuthAndXss.SanitizeForHtml("<script>alert('xss')</script>");
            Debug.Assert(!encoded.Contains("<script>"), "Raw script tag must be HTML-encoded");

            Console.WriteLine("All SafeVault security checks passed.");
        }
    }
}