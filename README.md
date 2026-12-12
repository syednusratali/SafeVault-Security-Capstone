# SafeVault Security Capstone Project

## Project Overview
SafeVault demonstrates secure coding practices across input validation, SQL injection prevention, salted password hashing, role-based access control (RBAC), cross-site scripting (XSS) output encoding, and security verification checks.

## Vulnerabilities Identified and Fixes Applied
- **Unvalidated Input and SQL Injection:** Unchecked user input (usernames, emails, roles) and string-concatenated queries allow injection payloads such as `' OR '1'='1`. Fixed with strict allow-list/format validation (`SafeVaultSecurity`) and parameterized `DbCommand` parameters (`@Username`).
- **Weak Credential Handling and Missing RBAC:** Storing plain-text passwords or failing to check user roles exposes accounts and privileged actions. Fixed using per-user random salts with PBKDF2-SHA256 (`Rfc2898DeriveBytes.Pbkdf2`), constant-time hash comparison (`CryptographicOperations.FixedTimeEquals`), and explicit `Admin` role verification (`CanAccessAdminVault`).
- **Cross-Site Scripting (XSS):** Rendering raw user input directly in HTML responses can execute injected scripts. Fixed by HTML-encoding untrusted strings with `WebUtility.HtmlEncode` (`SanitizeForHtml`).

## How Microsoft Copilot Assisted
Microsoft Copilot helped structure helper methods for input validation, parameterized database command creation, PBKDF2 password hashing and verification, RBAC checks, XSS output encoding, and test assertions covering positive and negative security cases.

## Verification
`SecurityTests.RunAllChecks()` verifies valid vs. malicious inputs, role enforcement (`Admin` vs. `User`), password verification, and HTML encoding of `<script>` payloads.