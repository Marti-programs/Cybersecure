using System;
using System.Collections.Generic;
using System.Data;
using System.Data.SqlClient;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace Cybersecure.Services
{
    public static class SecurityService
    {
        private const int SaltSize = 16;
        private const int KeySize = 32;
        private const int Iterations = 100000;

        public static (string hash, string salt) HashPassword(string password)
        {
            using (var algorithm = new Rfc2898DeriveBytes(password, SaltSize, Iterations, HashAlgorithmName.SHA256))
            {
                var salt = Convert.ToBase64String(algorithm.Salt);
                var hash = Convert.ToBase64String(algorithm.GetBytes(KeySize));
                return (hash, salt);
            }
        }

        public static bool VerifyPassword(string enteredPassword, string storedHash, string storedSalt)
        {
            var saltBytes = Convert.FromBase64String(storedSalt);
            using (var algorithm = new Rfc2898DeriveBytes(enteredPassword, saltBytes, Iterations, HashAlgorithmName.SHA256))
            {
                var hash = Convert.ToBase64String(algorithm.GetBytes(KeySize));
                return hash == storedHash;
            }
        }

        public static string GenerateTemporaryPassword()
        {
            const string chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
            var random = new Random();
            var result = new char[12];
            for (int i = 0; i < 12; i++)
            {
                result[i] = chars[random.Next(chars.Length)];
            }
            return new string(result);
        }

        public static int ComputeLevenshteinDistance(string s, string t)
        {
            int n = s.Length;
            int m = t.Length;
            int[,] d = new int[n + 1, m + 1];

            if (n == 0) return m;
            if (m == 0) return n;

            for (int i = 0; i <= n; d[i, 0] = i++) { }
            for (int j = 0; j <= m; d[0, j] = j++) { }

            for (int i = 1; i <= n; i++)
            {
                for (int j = 1; j <= m; j++)
                {
                    int cost = (t[j - 1] == s[i - 1]) ? 0 : 1;
                    d[i, j] = Math.Min(
                        Math.Min(d[i - 1, j] + 1, d[i, j - 1] + 1),
                        d[i - 1, j - 1] + cost);
                }
            }
            return d[n, m];
        }

        public static (bool isValid, string message) ValidatePasswordPolicy(string password, string oldPassword, bool policyEnabled, bool requireLevenshtein)
        {
            if (!policyEnabled) return (true, string.Empty);

            if (password.Length < 14)
                return (false, "Hasło musi mieć co najmniej 14 znaków.");
            if (!Regex.IsMatch(password, @"[A-Z]"))
                return (false, "Hasło musi zawierać przynajmniej jedną wielką literę.");
            if (!Regex.IsMatch(password, @"[a-z]"))
                return (false, "Hasło musi zawierać przynajmniej jedną małą literę.");
            if (!Regex.IsMatch(password, @"[0-9]"))
                return (false, "Hasło musi zawierać przynajmniej jedną cyfrę.");
            if (!Regex.IsMatch(password, @"[!@#$%^&*(),.?:{}|<>\-_+=]"))
                return (false, "Hasło musi zawierać przynajmniej jeden znak specjalny.");

            if (requireLevenshtein && !string.IsNullOrEmpty(oldPassword))
            {
                int distance = ComputeLevenshteinDistance(password, oldPassword);
                if (distance < 4)
                    return (false, $"Nowe hasło musi różnić się od poprzedniego o co najmniej 4 znaki (obecna odległość: {distance}).");
            }

            return (true, string.Empty);
        }
    }

    public static class auditService
    {
        private const string connectionString = @"Server=(localdb)\mssqllocaldb;Database=Cybersecure;Trusted_Connection=True;";
        private static readonly object sync = new object();
        private static readonly string hashFile = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "auditHashes.txt");
        private static string ipAddress;
        public static string currentUser = string.Empty;

        private static string getIpAddress()
        {
            if (ipAddress == null)
            {
                ipAddress = "127.0.0.1";
                try
                {
                    var address = Dns.GetHostEntry(Dns.GetHostName()).AddressList.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork);
                    if (address != null) ipAddress = address.ToString();
                }
                catch (SocketException)
                {
                }
            }
            return ipAddress;
        }

        public static void log(string username, string action, string description, bool success)
        {
            if (string.IsNullOrEmpty(username)) username = "-";
            if (username.Length > 200) username = username.Substring(0, 200);
            if (description.Length > 500) description = description.Substring(0, 500);

            lock (sync)
            {
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    conn.Open();
                    int id;
                    DateTime day;
                    string query = @"INSERT INTO [AuditLog] (Username, IpAddress, Action, Description, Result) VALUES (@username, @ip, @action, @description, @result);
                                     SELECT Id, CONVERT(date, EventDate) FROM [AuditLog] WHERE Id = SCOPE_IDENTITY()";

                    using (SqlCommand cmd = new SqlCommand(query, conn))
                    {
                        cmd.Parameters.AddWithValue("@username", username);
                        cmd.Parameters.AddWithValue("@ip", getIpAddress());
                        cmd.Parameters.AddWithValue("@action", action);
                        cmd.Parameters.AddWithValue("@description", description);
                        cmd.Parameters.AddWithValue("@result", success ? "sukces" : "blad");
                        using (var reader = cmd.ExecuteReader())
                        {
                            reader.Read();
                            id = reader.GetInt32(0);
                            day = reader.GetDateTime(1);
                        }
                    }

                    updateHash(conn, day, id);
                }

                checkAlerts(username, action, success);
            }
        }

        private static SortedDictionary<string, string> readHashes()
        {
            var result = new SortedDictionary<string, string>();
            if (File.Exists(hashFile))
            {
                foreach (string line in File.ReadAllLines(hashFile))
                {
                    var parts = line.Split(';');
                    if (parts.Length == 2) result[parts[0]] = parts[1];
                }
            }
            return result;
        }

        private static string computeHash(SqlConnection conn, DateTime day, int excludeId)
        {
            var text = new StringBuilder();
            string query = "SELECT Id, EventDate, Username, IpAddress, Action, Description, Result FROM [AuditLog] WHERE CONVERT(date, EventDate) = @day AND Id <> @exclude ORDER BY Id";

            using (SqlCommand cmd = new SqlCommand(query, conn))
            {
                cmd.Parameters.Add("@day", SqlDbType.Date).Value = day.Date;
                cmd.Parameters.AddWithValue("@exclude", excludeId);
                using (var reader = cmd.ExecuteReader())
                {
                    while (reader.Read())
                    {
                        text.Append(reader.GetInt32(0)).Append('|').Append(reader.GetDateTime(1).ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture));
                        for (int i = 2; i < 7; i++)
                        {
                            text.Append('|').Append(reader.GetString(i));
                        }
                        text.Append('\n');
                    }
                }
            }

            using (var sha = SHA256.Create())
            {
                return BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(text.ToString()))).Replace("-", "");
            }
        }

        private static void updateHash(SqlConnection conn, DateTime day, int newId)
        {
            var hashes = readHashes();
            string key = day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

            if (hashes.ContainsKey(key) && hashes[key] != computeHash(conn, day, newId)) return;

            hashes[key] = computeHash(conn, day, 0);
            File.WriteAllLines(hashFile, hashes.Select(h => h.Key + ";" + h.Value));
        }

        public static List<string> verify()
        {
            var problems = new List<string>();

            lock (sync)
            {
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    conn.Open();
                    var hashes = readHashes();
                    var days = new SortedSet<string>(hashes.Keys);

                    using (SqlCommand cmd = new SqlCommand("SELECT DISTINCT CONVERT(varchar(10), EventDate, 23) FROM [AuditLog]", conn))
                    {
                        using (var reader = cmd.ExecuteReader())
                        {
                            while (reader.Read())
                            {
                                days.Add(reader.GetString(0));
                            }
                        }
                    }

                    foreach (string key in days)
                    {
                        if (!DateTime.TryParseExact(key, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTime day))
                        {
                            problems.Add(key + ": nieprawidłowy wpis w pliku skrótów");
                        }
                        else if (!hashes.ContainsKey(key))
                        {
                            problems.Add(key + ": brak zapisanego skrótu dla dnia");
                        }
                        else if (hashes[key] != computeHash(conn, day, 0))
                        {
                            problems.Add(key + ": wpisy z tego dnia zostały zmienione lub usunięte");
                        }
                    }
                }
            }

            return problems;
        }

        private static int count(string query, string username, string action, int minutes)
        {
            using (SqlConnection conn = new SqlConnection(connectionString))
            {
                conn.Open();
                using (SqlCommand cmd = new SqlCommand(query, conn))
                {
                    cmd.Parameters.AddWithValue("@username", username);
                    cmd.Parameters.AddWithValue("@action", action);
                    cmd.Parameters.AddWithValue("@minutes", minutes);
                    return Convert.ToInt32(cmd.ExecuteScalar());
                }
            }
        }

        private static void checkAlerts(string username, string action, bool success)
        {
            if (success) return;

            if (action == "logowanieNieudane")
            {
                raiseAlert(username, "alertLogowania", action, 5, 5, "Wykryto co najmniej 5 nieudanych logowań na konto w ciągu 5 minut");
            }
            else if (action == "zmianaHasla")
            {
                raiseAlert(username, "alertHasla", action, 3, 10, "Wykryto co najmniej 3 nieudane zmiany hasła w ciągu 10 minut");
            }
        }

        private static void raiseAlert(string username, string alertAction, string sourceAction, int limit, int minutes, string description)
        {
            int failures = count("SELECT COUNT(*) FROM [AuditLog] WHERE Username = @username AND Action = @action AND Result = 'blad' AND EventDate >= DATEADD(minute, -@minutes, GETDATE())", username, sourceAction, minutes);
            int alerts = count("SELECT COUNT(*) FROM [AuditLog] WHERE Username = @username AND Action = @action AND EventDate >= DATEADD(minute, -@minutes, GETDATE())", username, alertAction, minutes);

            if (failures >= limit && alerts == 0)
            {
                log(username, alertAction, description, true);
            }
        }
    }

    public static class protectionService
    {
        public const string honeyUsername = "admin_backup";
        private const string connectionString = @"Server=(localdb)\mssqllocaldb;Database=Cybersecure;Trusted_Connection=True;";
        private const string recaptchaTestSiteKey = "6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI";
        private const string recaptchaTestSecretKey = "6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe";
        private const string recaptchaUrl = "http://localhost:53123/";
        private const string canaryWebUrl = "WSTAW_URL_TOKENA_WEB_Z_CANARYTOKENS";
        private const string canaryDnsHost = "WSTAW_HOST_TOKENA_DNS_Z_CANARYTOKENS";

        public static void initDatabase()
        {
            execute("IF COL_LENGTH('SystemSettings', 'MaxLoginAttempts') IS NULL ALTER TABLE [SystemSettings] ADD MaxLoginAttempts INT NOT NULL DEFAULT 3");
            execute("IF COL_LENGTH('Users', 'FailedAttempts') IS NULL ALTER TABLE [Users] ADD FailedAttempts INT NOT NULL DEFAULT 0");
            execute("IF COL_LENGTH('Users', 'LockoutEnd') IS NULL ALTER TABLE [Users] ADD LockoutEnd DATETIME NULL");
            execute("IF OBJECT_ID('SecurityEvents') IS NULL CREATE TABLE [SecurityEvents] (Id INT IDENTITY PRIMARY KEY, EventDate DATETIME NOT NULL DEFAULT GETDATE(), EventType NVARCHAR(50) NOT NULL, Username NVARCHAR(200) NULL)");
            execute("IF OBJECT_ID('AuditLog') IS NULL CREATE TABLE [AuditLog] (Id INT IDENTITY PRIMARY KEY, EventDate DATETIME NOT NULL DEFAULT GETDATE(), Username NVARCHAR(200) NOT NULL, IpAddress NVARCHAR(50) NOT NULL, Action NVARCHAR(50) NOT NULL, Description NVARCHAR(500) NOT NULL, Result NVARCHAR(10) NOT NULL)");

            var (hash, salt) = SecurityService.HashPassword(Guid.NewGuid().ToString());
            execute(@"IF NOT EXISTS (SELECT 1 FROM [Users] WHERE Username = @username)
                      INSERT INTO [Users] (Username, PasswordHash, Salt, RoleId, IsBlocked, IsFirstLogin, PasswordChangedDate, PasswordNeverExpires)
                      SELECT TOP 1 @username, @hash, @salt, Id, 0, 0, GETDATE(), 1 FROM [Roles] WHERE Permissions NOT LIKE '%admin%' AND Permissions NOT LIKE '%audit%'",
                    new SqlParameter("@username", honeyUsername),
                    new SqlParameter("@hash", hash),
                    new SqlParameter("@salt", salt));

            try
            {
                execute("IF NOT EXISTS (SELECT 1 FROM [Roles] WHERE RoleName = N'Audytor') INSERT INTO [Roles] (RoleName, Permissions) VALUES (N'Audytor', N'audit')");
            }
            catch (SqlException)
            {
            }

            createBaitFile();
        }

        private static void createBaitFile()
        {
            string path = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "backup_users.sql");
            File.WriteAllLines(path, new[]
            {
                "EXEC sp_addlinkedserver @server = N'" + canaryDnsHost + "';",
                "INSERT INTO [Users] (Username, Password) VALUES (N'" + honeyUsername + "', N'Zima2026!Backup#1');"
            });
        }

        private static void execute(string query, params SqlParameter[] parameters)
        {
            using (SqlConnection conn = new SqlConnection(connectionString))
            {
                conn.Open();
                using (SqlCommand cmd = new SqlCommand(query, conn))
                {
                    cmd.Parameters.AddRange(parameters);
                    cmd.ExecuteNonQuery();
                }
            }
        }

        private static int readNumber(string query, string username)
        {
            using (SqlConnection conn = new SqlConnection(connectionString))
            {
                conn.Open();
                using (SqlCommand cmd = new SqlCommand(query, conn))
                {
                    cmd.Parameters.AddWithValue("@username", username);
                    var result = cmd.ExecuteScalar();
                    return result == null || result == DBNull.Value ? 0 : Convert.ToInt32(result);
                }
            }
        }

        public static void logEvent(string eventType, string username)
        {
            execute("INSERT INTO [SecurityEvents] (EventType, Username) VALUES (@type, @username)",
                    new SqlParameter("@type", eventType),
                    new SqlParameter("@username", username));
        }

        public static int getLockoutSeconds(string username)
        {
            return readNumber("SELECT DATEDIFF(second, GETDATE(), LockoutEnd) FROM [Users] WHERE Username = @username AND LockoutEnd > GETDATE()", username);
        }

        public static void registerFailure(string username)
        {
            execute(@"UPDATE u
                      SET FailedAttempts = CASE WHEN u.FailedAttempts + 1 >= s.MaxLoginAttempts THEN 0 ELSE u.FailedAttempts + 1 END,
                          LockoutEnd = CASE WHEN u.FailedAttempts + 1 >= s.MaxLoginAttempts THEN DATEADD(minute, 15, GETDATE()) ELSE NULL END
                      FROM [Users] u
                      JOIN [SystemSettings] s ON s.Id = 1
                      WHERE u.Username = @username",
                    new SqlParameter("@username", username));

            if (getLockoutSeconds(username) > 0)
            {
                logEvent("blokada", username);
                auditService.log(username, "blokadaKonta", "Konto zablokowane na 15 minut po przekroczeniu limitu nieudanych logowań", true);
            }
        }

        public static void resetFailures(string username)
        {
            execute("UPDATE [Users] SET FailedAttempts = 0, LockoutEnd = NULL WHERE Username = @username",
                    new SqlParameter("@username", username));
        }

        public static void triggerHoneyAlert(string username)
        {
            logEvent("kontoPulapka", username);
            auditService.log(username, "kontoPulapka", "Próba logowania na konto-pułapkę", false);

            Task.Run(async () =>
            {
                try
                {
                    ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
                    using (var client = new HttpClient())
                    {
                        client.DefaultRequestHeaders.UserAgent.ParseAdd("CybersecureHoneyAccount");
                        await client.GetAsync(canaryWebUrl);
                    }
                }
                catch (Exception ex)
                {
                    Debug.WriteLine(ex.Message);
                }
            });
        }

        public static async Task<string> getRecaptchaToken()
        {
            using (var listener = new HttpListener())
            {
                listener.Prefixes.Add(recaptchaUrl);
                listener.Start();
                Process.Start(recaptchaUrl);
                var timeout = Task.Delay(TimeSpan.FromMinutes(2));

                while (true)
                {
                    var contextTask = listener.GetContextAsync();
                    if (await Task.WhenAny(contextTask, timeout) != contextTask) return string.Empty;

                    var context = await contextTask;
                    string token = string.Empty;

                    if (context.Request.HttpMethod == "POST")
                    {
                        using (var reader = new StreamReader(context.Request.InputStream))
                        {
                            var match = Regex.Match(await reader.ReadToEndAsync(), "g-recaptcha-response=([^&]+)");
                            if (match.Success) token = Uri.UnescapeDataString(match.Groups[1].Value);
                        }
                    }

                    string body = token == string.Empty
                        ? "<script src=\"https://www.google.com/recaptcha/api.js\" async defer></script><form method=\"post\"><div class=\"g-recaptcha\" data-sitekey=\"" + recaptchaTestSiteKey + "\"></div><button>Potwierdź</button></form>"
                        : "<p>Gotowe. Wróć do aplikacji.</p>";
                    byte[] bytes = Encoding.UTF8.GetBytes("<!DOCTYPE html><meta charset=\"utf-8\">" + body);
                    context.Response.ContentType = "text/html; charset=utf-8";
                    context.Response.ContentLength64 = bytes.Length;
                    await context.Response.OutputStream.WriteAsync(bytes, 0, bytes.Length);
                    context.Response.Close();

                    if (token != string.Empty) return token;
                }
            }
        }

        public static async Task<bool> verifyRecaptchaToken(string token)
        {
            if (string.IsNullOrEmpty(token)) return false;

            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            using (var client = new HttpClient())
            {
                var content = new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    { "secret", recaptchaTestSecretKey },
                    { "response", token }
                });
                var response = await client.PostAsync("https://www.google.com/recaptcha/api/siteverify", content);
                string json = await response.Content.ReadAsStringAsync();
                return Regex.IsMatch(json, "\"success\"\\s*:\\s*true");
            }
        }
    }

    public class memoryCaptcha
    {
        private const string symbols = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789#@%&";
        private const int length = 5;
        private const int validSeconds = 60;
        private string code;
        private DateTime expiresAt;

        public Bitmap create(int width, int height)
        {
            var bytes = new byte[length];
            using (var generator = RandomNumberGenerator.Create())
            {
                generator.GetBytes(bytes);
            }

            code = new string(bytes.Select(b => symbols[b % symbols.Length]).ToArray());
            expiresAt = DateTime.Now.AddSeconds(validSeconds);

            var image = new Bitmap(width, height);
            using (var graphics = Graphics.FromImage(image))
            using (var font = new Font("Consolas", height / 2, FontStyle.Bold, GraphicsUnit.Pixel))
            using (var format = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center })
            {
                graphics.Clear(Color.WhiteSmoke);
                graphics.DrawString(string.Join(" ", code.ToCharArray()), font, Brushes.Black, new RectangleF(0, 0, width, height), format);
            }
            return image;
        }

        public bool verify(string answer)
        {
            bool isValid = code != null && DateTime.Now <= expiresAt && string.Equals(answer.Trim(), code, StringComparison.OrdinalIgnoreCase);
            code = null;
            return isValid;
        }
    }
}