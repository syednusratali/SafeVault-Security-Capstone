using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Text.RegularExpressions;

namespace SafeVault
{
    public static class SafeVaultSecurity
    {
        private static readonly HashSet<string> AllowedRoles = new(StringComparer.OrdinalIgnoreCase)
        {
            "User",
            "Admin"
        };

        public static bool IsValidUsername(string? username)
        {
            if (string.IsNullOrWhiteSpace(username)) return false;
            return Regex.IsMatch(username.Trim(), @"^[a-zA-Z0-9_]{3,20}$");
        }

        public static bool IsValidEmail(string? email)
        {
            if (string.IsNullOrWhiteSpace(email)) return false;
            return Regex.IsMatch(email.Trim(), @"^[^@\s]+@[^@\s]+\.[^@\s]+$");
        }

        public static bool IsValidRole(string? role)
        {
            return !string.IsNullOrWhiteSpace(role) && AllowedRoles.Contains(role.Trim());
        }

        public static DbCommand CreateFindUserByUsernameCommand(DbConnection connection, string username)
        {
            if (!IsValidUsername(username))
                throw new ArgumentException("Invalid username format.", nameof(username));

            DbCommand cmd = connection.CreateCommand();
            cmd.CommandText = "SELECT Id, Username, Email, Role FROM Users WHERE Username = @Username;";

            DbParameter param = cmd.CreateParameter();
            param.ParameterName = "@Username";
            param.DbType = DbType.String;
            param.Value = username.Trim();
            cmd.Parameters.Add(param);

            return cmd;
        }
    }
}