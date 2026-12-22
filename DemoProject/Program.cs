using System.Diagnostics;
using System.Net;
using System.Net.Mail;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.IdentityModel.Tokens.Jwt;
using Microsoft.IdentityModel.Tokens;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls("http://0.0.0.0:5000");

var cfg = builder.Configuration;
var app = builder.Build();

var gate = new object();
var logGate = new object();

string stage = "Locked";

string dataDir = Path.Combine(app.Environment.ContentRootPath, "security-data");
Directory.CreateDirectory(dataDir);

string otpStatePath = Path.Combine(dataDir, "otp_state.json");
string rsaPrivatePath = Path.Combine(dataDir, "jwt-private.pem");

byte[] otpHmacKey = LoadOrCreateSecret(
    Path.Combine(dataDir, "otp-hmac.key"));

byte[] LoadOrCreateSecret(string path)
{
    if (File.Exists(path))
        return File.ReadAllBytes(path);

    byte[] key = RandomNumberGenerator.GetBytes(32);
    File.WriteAllBytes(path, key);
    return key;
}

using RSA jwtPrivateRsa = RSA.Create();

if (File.Exists(rsaPrivatePath))
{
    jwtPrivateRsa.ImportFromPem(File.ReadAllText(rsaPrivatePath));
}
else
{
    jwtPrivateRsa.KeySize = 3072;
    File.WriteAllText(
        rsaPrivatePath,
        jwtPrivateRsa.ExportPkcs8PrivateKeyPem());

    if (!OperatingSystem.IsWindows())
    {
        File.SetUnixFileMode(
            rsaPrivatePath,
            UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }
}

using RSA jwtPublicRsa = RSA.Create();
jwtPublicRsa.ImportParameters(jwtPrivateRsa.ExportParameters(false));

const int PbkdfIterations = 600000;
const int OtpLifetimeSeconds = 15;

byte[]? passwordDerivedKey = null;
byte[]? sessionCryptoKey = null;
byte[]? otpHash = null;

DateTime otpExpiry = DateTime.MinValue;
int otpFails = 0;
DateTime otpBlockedUntil = DateTime.MinValue;

int pwFails = 0;
DateTime pwBlockedUntil = DateTime.MinValue;

string phoneToken = "";
int tokenFails = 0;
DateTime tokenExpiry = DateTime.MinValue;

string sessionId = "";
string sessionUser = "";
string sessionMethod = "";
bool accessGranted = false;

string logPath = OperatingSystem.IsLinux()
    ? Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        "oslock-logs",
        "login_log.txt")
    : Path.Combine(app.Environment.ContentRootPath, "login_log.txt");

bool lockMode = cfg.GetValue<bool>("LockMode", true);
Process? kiosk = null;
System.Threading.Timer? watchdog = null;
DateTime lastKioskStart = DateTime.MinValue;
bool shuttingDown = false;

bool blockShortcuts = cfg.GetValue<bool>("BlockShortcuts", false);
bool shortcutsBlocked = false;

string shortcutBackupPath = Path.Combine(
    Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
    "oslock-logs",
    "shortcuts_backup.json");

OtpState LoadOtpState()
{
    try
    {
        if (!File.Exists(otpStatePath))
            return new OtpState(0, DateTime.MinValue);

        return JsonSerializer.Deserialize<OtpState>(
            File.ReadAllText(otpStatePath))
            ?? new OtpState(0, DateTime.MinValue);
    }
    catch
    {
        return new OtpState(0, DateTime.MinValue);
    }
}

void SaveOtpState()
{
    try
    {
        string temp = otpStatePath + ".tmp";

        File.WriteAllText(
            temp,
            JsonSerializer.Serialize(
                new OtpState(otpFails, otpBlockedUntil)));

        File.Move(temp, otpStatePath, true);
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[OTP STATE ERROR] {ex.Message}");
    }
}

var savedOtpState = LoadOtpState();
otpFails = savedOtpState.FailedAttempts;
otpBlockedUntil = savedOtpState.BlockedUntil;

bool IsLocal(HttpContext c) =>
    c.Connection.RemoteIpAddress is { } ip &&
    IPAddress.IsLoopback(ip);

app.Use(async (ctx, next) =>
{
    if (!IsLocal(ctx) &&
        (ctx.Request.Path == "/" ||
         ctx.Request.Path == "/index.html"))
    {
        ctx.Request.Path = "/phone.html";
    }

    await next();
});

app.UseDefaultFiles();
app.UseStaticFiles();

app.Use(async (ctx, next) =>
{
    string? auth = ctx.Request.Headers.Authorization.FirstOrDefault();

    if (!string.IsNullOrWhiteSpace(auth) &&
        auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
    {
        string token = auth["Bearer ".Length..].Trim();

        try
        {
            var handler = new JwtSecurityTokenHandler();

            var parameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = new RsaSecurityKey(jwtPublicRsa),
                ValidateIssuer = true,
                ValidIssuer = "OSLock",
                ValidateAudience = true,
                ValidAudience = "OSLockClient",
                ValidateLifetime = true,
                ClockSkew = TimeSpan.Zero
            };

            ctx.User = handler.ValidateToken(
                token,
                parameters,
                out _);
        }
        catch
        {
            ctx.Response.StatusCode = 401;
            await ctx.Response.WriteAsJsonAsync(
                new { success = false, message = "Invalid or expired token." });
            return;
        }
    }

    await next();
});

void Log(string ev, string details = "")
{
    try
    {
        string line =
            $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] SESSION={sessionId} USER={sessionUser} EVENT={ev} {details}"
            .TrimEnd();

        lock (logGate)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(logPath)!);
            File.AppendAllText(logPath, line + Environment.NewLine);
        }
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[LOG ERROR] {ex.Message}");
    }
}

void Logout(string reason)
{
    bool was;

    lock (gate)
    {
        was = accessGranted;
        accessGranted = false;
        stage = "Locked";

        otpHash = null;
        otpExpiry = DateTime.MinValue;

        phoneToken = "";
        tokenFails = 0;
        tokenExpiry = DateTime.MinValue;

        if (passwordDerivedKey != null)
            CryptographicOperations.ZeroMemory(passwordDerivedKey);

        if (sessionCryptoKey != null)
            CryptographicOperations.ZeroMemory(sessionCryptoKey);

        passwordDerivedKey = null;
        sessionCryptoKey = null;
    }

    if (was)
        Log("LOGOUT", $"REASON={reason}");
}

string? GetLanIp()
{
    foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
    {
        if (n.OperationalStatus != OperationalStatus.Up)
            continue;

        if (n.NetworkInterfaceType is
            NetworkInterfaceType.Loopback or
            NetworkInterfaceType.Tunnel)
            continue;

        var p = n.GetIPProperties();

        if (p.GatewayAddresses.Count == 0)
            continue;

        foreach (var a in p.UnicastAddresses)
        {
            if (a.Address.AddressFamily != AddressFamily.InterNetwork)
                continue;

            string ip = a.Address.ToString();

            if (ip.StartsWith("10.0.2."))
                continue;

            return ip;
        }
    }

    return null;
}

bool CheckPassword(string user, string pass)
{
    if (string.IsNullOrEmpty(pass))
        return false;

    if (OperatingSystem.IsWindows())
    {
        bool ok = WinAuth.LogonUser(
            user,
            Environment.MachineName,
            pass,
            3,
            0,
            out var h);

        if (ok)
            WinAuth.CloseHandle(h);

        return ok;
    }

    if (OperatingSystem.IsLinux())
        return PamAuth.Check(user, pass);

    return false;
}

async Task<Result> SendNewOtp()
{
    string code = RandomNumberGenerator
        .GetInt32(100000, 1000000)
        .ToString();

    lock (gate)
    {
        if (DateTime.UtcNow < otpBlockedUntil)
            return new Result(false, "OTP verification is blocked.");

        otpHash = HMACSHA256.HashData(
            otpHmacKey,
            Encoding.UTF8.GetBytes(code));

        // The 15 seconds start only after the code has been delivered
        otpExpiry = DateTime.MinValue;
    }

    bool mailOn = cfg.GetValue<bool>("Mail:Enabled");

    if (cfg.GetValue<bool>("ShowOtpInConsole") || !mailOn)
        Console.WriteLine($"[DEMO] OTP = {code}");

    // Demo mode: no email, the OTP is shown in the console
    if (!mailOn)
    {
        lock (gate)
            otpExpiry = DateTime.UtcNow.AddSeconds(OtpLifetimeSeconds);

        Log("OTP_GENERATED", "EMAIL=OFF");

        return new Result(
            true,
            $"Email is off; the OTP is in the console. It expires in {OtpLifetimeSeconds} seconds.");
    }

    // No secrets in the source code: they come from the settings or an environment variable
    string toEmail = cfg["Mail:ReceiverEmail"] ?? "";
    string sender = cfg["Mail:SenderEmail"] ?? "";
    string appPassword =
        Environment.GetEnvironmentVariable("OSLOCK_MAIL_PASSWORD")
        ?? cfg["Mail:AppPassword"]
        ?? "";

    if (string.IsNullOrWhiteSpace(toEmail) ||
        string.IsNullOrWhiteSpace(sender) ||
        string.IsNullOrWhiteSpace(appPassword))
    {
        lock (gate)
        {
            otpHash = null;
            otpExpiry = DateTime.MinValue;
        }

        return new Result(
            false,
            "Email is not configured. Set Mail:SenderEmail, Mail:ReceiverEmail and OSLOCK_MAIL_PASSWORD.");
    }

    try
    {
        using var client = new SmtpClient(
            cfg["Mail:SmtpHost"],
            cfg.GetValue<int>("Mail:SmtpPort"))
        {
            EnableSsl = true,
            Credentials = new NetworkCredential(sender, appPassword),
            Timeout = 20000
        };

        using var msg = new MailMessage(sender, toEmail)
        {
            Subject = "Your login OTP",
            Body =
                $"Your login OTP is: {code}\n\n" +
                $"This code expires in {OtpLifetimeSeconds} seconds. Do not share it."
        };

        await client.SendMailAsync(msg);

        lock (gate)
            otpExpiry = DateTime.UtcNow.AddSeconds(OtpLifetimeSeconds);

        Log("OTP_EMAIL_SENT", $"TO={toEmail}");

        return new Result(true, $"OTP sent. It expires in {OtpLifetimeSeconds} seconds.");
    }
    catch (Exception ex)
    {
        lock (gate)
        {
            otpHash = null;
            otpExpiry = DateTime.MinValue;
        }

        Console.WriteLine($"[EMAIL ERROR] {ex.GetType().Name}: {ex.Message}");
        Log("OTP_EMAIL_FAILED", $"ERROR={ex.GetType().Name}");

        return new Result(false, "Could not send email. Check SMTP settings.");
    }
}

async Task<Result> TryLogin(
    string user,
    string password,
    string method,
    string from)
{
    lock (gate)
    {
        if (DateTime.UtcNow < otpBlockedUntil)
        {
            int remaining = Math.Max(
                1,
                (int)Math.Ceiling(
                    (otpBlockedUntil - DateTime.UtcNow).TotalSeconds));

            return new Result(
                false,
                $"OTP authentication blocked. Wait {remaining} seconds.");
        }

        if (otpBlockedUntil != DateTime.MinValue)
        {
            otpBlockedUntil = DateTime.MinValue;
            otpFails = 0;
            SaveOtpState();
        }

        // A pending login blocks a new one only while its OTP is still valid
        if (stage == "OtpPending" &&
            otpHash != null &&
            DateTime.UtcNow < otpExpiry)
            return new Result(false, "An OTP has already been requested.");

        if (DateTime.UtcNow < pwBlockedUntil)
            return new Result(false, "Password login blocked. Try again later.");
    }

    if (!CheckPassword(user, password))
    {
        lock (gate)
        {
            pwFails++;

            if (pwFails >= 5)
            {
                pwBlockedUntil = DateTime.UtcNow.AddSeconds(60);
                pwFails = 0;
            }
        }

        return new Result(false, "Incorrect password.");
    }

    byte[] derived = Rfc2898DeriveBytes.Pbkdf2(
        password,
        RandomNumberGenerator.GetBytes(16),
        PbkdfIterations,
        HashAlgorithmName.SHA256,
        32);

    lock (gate)
    {
        pwFails = 0;

        if (passwordDerivedKey != null)
            CryptographicOperations.ZeroMemory(passwordDerivedKey);

        passwordDerivedKey = derived;

        otpHash = null;
        otpExpiry = DateTime.MinValue;

        sessionId = Guid.NewGuid().ToString("N");
        sessionUser = user;
        sessionMethod = method;
        accessGranted = false;
        stage = "Locked";
    }

    Log("PASSWORD_OK", $"METHOD={method} FROM={from}");

    var res = await SendNewOtp();

    if (!res.success)
        return res;

    lock (gate)
    {
        stage = "OtpPending";
    }

    return res;
}

Result VerifyOtp(string? code, string via)
{
    lock (gate)
    {
        if (stage != "OtpPending")
            return new Result(false, "Enter your password first.");

        if (DateTime.UtcNow < otpBlockedUntil)
        {
            int remaining = Math.Max(
                1,
                (int)Math.Ceiling(
                    (otpBlockedUntil - DateTime.UtcNow).TotalSeconds));

            return new Result(
                false,
                $"Too many incorrect attempts. Wait {remaining} seconds.");
        }

        if (otpBlockedUntil != DateTime.MinValue)
        {
            otpBlockedUntil = DateTime.MinValue;
            otpFails = 0;
            SaveOtpState();
        }

        string entered = code?.Trim() ?? "";

        if (otpHash == null || DateTime.UtcNow >= otpExpiry)
        {
            otpHash = null;
            return new Result(false, "OTP expired. Request a new code.");
        }

        bool correct = false;

        if (entered.Length == 6 && entered.All(char.IsDigit))
        {
            byte[] enteredHash = HMACSHA256.HashData(
                otpHmacKey,
                Encoding.UTF8.GetBytes(entered));

            correct = CryptographicOperations.FixedTimeEquals(
                enteredHash,
                otpHash);
        }

        if (!correct)
        {
            otpFails++;

            if (otpFails >= 3)
            {
                otpBlockedUntil = DateTime.UtcNow.AddSeconds(60);
                otpHash = null;
                otpExpiry = DateTime.MinValue;

                SaveOtpState();

                stage = "Locked";
                phoneToken = "";

                if (passwordDerivedKey != null)
                    CryptographicOperations.ZeroMemory(passwordDerivedKey);

                passwordDerivedKey = null;

                Log("OTP_TEMPORARILY_BLOCKED", $"VIA={via}");

                return new Result(
                    false,
                    "Three incorrect attempts. Blocked for 60 seconds.");
            }

            SaveOtpState();

            return new Result(
                false,
                $"Incorrect OTP. {3 - otpFails} attempts remaining.");
        }

        if (passwordDerivedKey == null)
            return new Result(false, "Password session expired. Login again.");

        try
        {
            byte[] otpMaterial = Encoding.UTF8.GetBytes(entered);
            byte[] sessionSalt = Encoding.UTF8.GetBytes(sessionId);

            byte[] combinedSalt = new byte[
                otpMaterial.Length + sessionSalt.Length];

            Buffer.BlockCopy(
                otpMaterial, 0,
                combinedSalt, 0,
                otpMaterial.Length);

            Buffer.BlockCopy(
                sessionSalt, 0,
                combinedSalt, otpMaterial.Length,
                sessionSalt.Length);

            sessionCryptoKey = HKDF.DeriveKey(
                HashAlgorithmName.SHA256,
                passwordDerivedKey,
                32,
                combinedSalt,
                Encoding.UTF8.GetBytes("OSLock-AES-256-GCM-v1"));

            byte[] nonce = RandomNumberGenerator.GetBytes(12);
            byte[] plain = Encoding.UTF8.GetBytes(sessionId);
            byte[] cipher = new byte[plain.Length];
            byte[] tag = new byte[16];
            byte[] recovered = new byte[plain.Length];

            using (var aes = new AesGcm(sessionCryptoKey, 16))
                aes.Encrypt(nonce, plain, cipher, tag);

            using (var aes = new AesGcm(sessionCryptoKey, 16))
                aes.Decrypt(nonce, cipher, tag, recovered);

            if (!CryptographicOperations.FixedTimeEquals(plain, recovered))
                return new Result(false, "Session encryption check failed.");

            var handler = new JwtSecurityTokenHandler();

            var credentials = new SigningCredentials(
                new RsaSecurityKey(jwtPrivateRsa),
                SecurityAlgorithms.RsaSha256);

            var claims = new[]
            {
                new Claim(ClaimTypes.Name, sessionUser),
                new Claim("session_id", sessionId),
                new Claim("login_method", sessionMethod),
                new Claim("key_bind", Convert.ToBase64String(
                    HMACSHA256.HashData(
                        sessionCryptoKey,
                        Encoding.UTF8.GetBytes(sessionId)))),
                new Claim("jti", Guid.NewGuid().ToString("N"))
            };

            var descriptor = new SecurityTokenDescriptor
            {
                Subject = new ClaimsIdentity(claims),
                Issuer = "OSLock",
                Audience = "OSLockClient",
                Expires = DateTime.UtcNow.AddMinutes(15),
                SigningCredentials = credentials
            };

            string token = handler.CreateEncodedJwt(descriptor);

            var validation = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = new RsaSecurityKey(jwtPublicRsa),
                ValidateIssuer = true,
                ValidIssuer = "OSLock",
                ValidateAudience = true,
                ValidAudience = "OSLockClient",
                ValidateLifetime = true,
                ClockSkew = TimeSpan.Zero
            };

            handler.ValidateToken(token, validation, out _);

            stage = "Unlocked";
            accessGranted = true;

            otpHash = null;
            otpExpiry = DateTime.MinValue;

            otpFails = 0;
            otpBlockedUntil = DateTime.MinValue;
            SaveOtpState();

            phoneToken = "";

            if (passwordDerivedKey != null)
                CryptographicOperations.ZeroMemory(passwordDerivedKey);

            passwordDerivedKey = null;

            Log("OTP_VERIFIED", $"VIA={via}");
            Log("JWT_VALIDATED", $"SESSION={sessionId}");
            Log("AES_SESSION_KEY_DERIVED", "AES-256-GCM");
            Log("DESKTOP_ACCESS_GRANTED", $"METHOD={sessionMethod}");

            return new Result(true, "Unlocked", token);
        }
        catch (Exception ex)
        {
            Log("AUTH_FINALIZATION_FAILED", $"ERROR={ex.GetType().Name}");
            return new Result(false, "Authentication finalization failed.");
        }
    }
}

// Linux kiosk helpers

int RunTool(string file, params string[] args)
{
    try
    {
        var psi = new ProcessStartInfo(file)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        foreach (var a in args)
            psi.ArgumentList.Add(a);

        using var pr = Process.Start(psi)!;
        pr.WaitForExit(3000);

        return pr.HasExited ? pr.ExitCode : -1;
    }
    catch { return -1; }
}

string? FindBrowser(out bool isFirefox)
{
    isFirefox = false;

    string[] names =
    {
        "chromium", "chromium-browser", "google-chrome",
        "google-chrome-stable", "microsoft-edge", "firefox"
    };

    var dirs = (Environment.GetEnvironmentVariable("PATH") ?? "")
        .Split(':', StringSplitOptions.RemoveEmptyEntries);

    foreach (var n in names)
    {
        foreach (var d in dirs)
        {
            string full = Path.Combine(d, n);

            if (File.Exists(full))
            {
                isFirefox = n == "firefox";
                return full;
            }
        }
    }

    return null;
}

bool IsKioskRunning() =>
    RunTool("pgrep", "-f", "oslock-profile") == 0;

void StartKiosk()
{
    try
    {
        lastKioskStart = DateTime.UtcNow;

        if (blockShortcuts && lockMode)
            _ = Task.Run(BlockShortcuts);

        string? exe = FindBrowser(out bool ff);

        if (exe == null)
        {
            Console.WriteLine("[KIOSK] No browser found.");
            return;
        }

        string profile = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            "oslock-profile");

        Directory.CreateDirectory(profile);

        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false
        };

        if (ff)
        {
            if (lockMode)
                psi.ArgumentList.Add("--kiosk");

            psi.ArgumentList.Add("--no-remote");
            psi.ArgumentList.Add("--profile");
            psi.ArgumentList.Add(profile);
        }
        else
        {
            psi.ArgumentList.Add(lockMode ? "--kiosk" : "--start-maximized");
            psi.ArgumentList.Add($"--user-data-dir={profile}");
            psi.ArgumentList.Add("--no-first-run");
            psi.ArgumentList.Add("--no-default-browser-check");
            psi.ArgumentList.Add("--disable-session-crashed-bubble");
        }

        psi.ArgumentList.Add("http://localhost:5000/");
        kiosk = Process.Start(psi);

        Console.WriteLine($"[KIOSK] Started: {exe}");
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[KIOSK ERROR] {ex.Message}");
    }
}

void StopKiosk()
{
    try
    {
        if (kiosk != null && !kiosk.HasExited)
            kiosk.Kill(true);
    }
    catch { }

    kiosk = null;
    RunTool("pkill", "-f", "oslock-profile");
}

Result AfterVerify(Result r)
{
    if (r.success && OperatingSystem.IsLinux())
    {
        _ = Task.Delay(800).ContinueWith(_ =>
        {
            StopKiosk();
            RestoreShortcuts();
        });
    }

    return r;
}

void KioskWatchdog()
{
    try
    {
        if (shuttingDown || !lockMode)
            return;

        string st;

        lock (gate)
            st = stage;

        if (st == "Unlocked")
            return;

        if ((DateTime.UtcNow - lastKioskStart).TotalSeconds < 2)
            return;

        if (!IsKioskRunning())
            StartKiosk();
    }
    catch { }
}

string? RunToolOut(string file, params string[] args)
{
    try
    {
        var psi = new ProcessStartInfo(file)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        foreach (var a in args)
            psi.ArgumentList.Add(a);

        using var pr = Process.Start(psi)!;
        string o = pr.StandardOutput.ReadToEnd();
        pr.WaitForExit(3000);

        return pr.ExitCode == 0 ? o : null;
    }
    catch { return null; }
}

List<(string schema, string key)> ShortcutKeys()
{
    var l = new List<(string, string)>();

    foreach (var k in new[]
    {
        "switch-applications", "switch-applications-backward",
        "switch-windows", "switch-windows-backward",
        "switch-group", "switch-group-backward", "close",
        "minimize", "show-desktop", "panel-main-menu",
        "panel-run-dialog", "switch-to-workspace-left",
        "switch-to-workspace-right", "switch-to-workspace-up",
        "switch-to-workspace-down"
    })
        l.Add(("org.gnome.desktop.wm.keybindings", k));

    l.Add(("org.gnome.mutter", "overlay-key"));

    foreach (var k in new[] { "toggle-overview", "toggle-application-view" })
        l.Add(("org.gnome.shell.keybindings", k));

    for (int i = 1; i <= 9; i++)
        l.Add(("org.gnome.shell.keybindings", $"switch-to-application-{i}"));

    foreach (var k in new[] { "terminal", "logout", "home", "www", "help", "search" })
        l.Add(("org.gnome.settings-daemon.plugins.media-keys", k));

    return l;
}

void BlockShortcuts()
{
    try
    {
        if (!OperatingSystem.IsLinux() || shortcutsBlocked)
            return;

        var saved = new Dictionary<string, string>();

        foreach (var (schema, key) in ShortcutKeys())
        {
            string? val = RunToolOut("gsettings", "get", schema, key);

            if (val != null)
                saved[$"{schema}|{key}"] = val.Trim();
        }

        if (saved.Count == 0)
            return;

        Directory.CreateDirectory(Path.GetDirectoryName(shortcutBackupPath)!);

        File.WriteAllText(
            shortcutBackupPath,
            JsonSerializer.Serialize(saved));

        foreach (var kv in saved)
        {
            var parts = kv.Key.Split('|');

            RunTool(
                "gsettings",
                "set",
                parts[0],
                parts[1],
                kv.Value.StartsWith("'") ? "''" : "@as []");
        }

        shortcutsBlocked = true;
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[SHORTCUTS ERROR] {ex.Message}");
    }
}

void RestoreShortcuts()
{
    try
    {
        if (!OperatingSystem.IsLinux() || !File.Exists(shortcutBackupPath))
            return;

        var saved =
            JsonSerializer.Deserialize<Dictionary<string, string>>(
                File.ReadAllText(shortcutBackupPath));

        if (saved != null)
        {
            foreach (var kv in saved)
            {
                var parts = kv.Key.Split('|');
                RunTool("gsettings", "set", parts[0], parts[1], kv.Value);
            }
        }

        File.Delete(shortcutBackupPath);
        shortcutsBlocked = false;
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[SHORTCUTS ERROR] {ex.Message}");
    }
}

// API routes

app.MapGet("/api/user", () => new { name = Environment.UserName });

app.MapGet("/api/platform", () =>
    new { kiosk = OperatingSystem.IsLinux() });

app.MapGet("/api/status", () =>
{
    lock (gate)
    {
        var now = DateTime.UtcNow;

        int otpLeft = stage == "OtpPending" && otpHash != null && otpExpiry > now
            ? (int)Math.Ceiling((otpExpiry - now).TotalSeconds)
            : 0;

        int blocked = otpBlockedUntil > now
            ? (int)Math.Ceiling((otpBlockedUntil - now).TotalSeconds)
            : 0;

        return new { stage, otpSecondsLeft = otpLeft, blockedSeconds = blocked };
    }
});

app.MapGet("/api/secure", (HttpContext c) =>
{
    if (c.User.Identity?.IsAuthenticated != true)
        return Results.Unauthorized();

    string? tokenSession = c.User.FindFirst("session_id")?.Value;
    string? tokenBind = c.User.FindFirst("key_bind")?.Value;

    lock (gate)
    {
        // After logout, or for a token from an older session, access is refused
        if (!accessGranted || sessionCryptoKey == null ||
            tokenSession != sessionId || string.IsNullOrEmpty(tokenBind))
            return Results.Unauthorized();

        string expected = Convert.ToBase64String(
            HMACSHA256.HashData(
                sessionCryptoKey,
                Encoding.UTF8.GetBytes(sessionId)));

        if (!CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(expected),
                Encoding.UTF8.GetBytes(tokenBind)))
            return Results.Unauthorized();
    }

    return Results.Ok(new
    {
        success = true,
        user = c.User.Identity.Name,
        session = c.User.FindFirst("session_id")?.Value
    });
});

app.MapPost("/api/login", async (HttpContext c, LoginBody b) =>
{
    if (!IsLocal(c))
        return Results.Json(new Result(false, "Laptop only."), statusCode: 403);

    string user = string.IsNullOrWhiteSpace(b.username)
        ? Environment.UserName
        : b.username.Trim();

    return Results.Json(await TryLogin(
        user,
        b.password ?? "",
        "Laptop",
        c.Connection.RemoteIpAddress?.ToString() ?? "?"));
});

app.MapPost("/api/phone/start", (HttpContext c) =>
{
    if (!IsLocal(c))
        return Results.Json(new { success = false, message = "Laptop only." }, statusCode: 403);

    string? ip = GetLanIp();

    if (ip == null)
        return Results.Json(new { success = false, message = "Could not find WiFi IP." });

    string t = RandomNumberGenerator.GetInt32(100000, 1000000).ToString();

    lock (gate)
    {
        phoneToken = t;
        tokenFails = 0;
        tokenExpiry = DateTime.UtcNow.AddMinutes(5);
    }

    return Results.Json(new
    {
        success = true,
        url = $"{ip}:5000   Code: {t}",
        address = $"{ip}:5000",
        code = t
    });
});

app.MapPost("/api/phone/login", async (HttpContext c, PhoneBody b) =>
{
    lock (gate)
    {
        if (phoneToken == "" ||
            b.token?.Trim() != phoneToken ||
            DateTime.UtcNow > tokenExpiry)
        {
            if (phoneToken != "" && ++tokenFails >= 5)
                phoneToken = "";

            return Results.Json(new Result(false, "Code is wrong or expired."));
        }
    }

    var res = await TryLogin(
        Environment.UserName,
        b.password ?? "",
        "Phone",
        c.Connection.RemoteIpAddress?.ToString() ?? "?");

    if (res.success)
    {
        lock (gate)
            tokenExpiry = DateTime.UtcNow.AddMinutes(10);
    }

    return Results.Json(res);
});

app.MapPost("/api/otp/verify", (HttpContext c, CodeBody b) =>
{
    if (!IsLocal(c))
        return Results.Json(new Result(false, "Laptop only."), statusCode: 403);

    return Results.Json(AfterVerify(VerifyOtp(b.code, "Laptop popup")));
});

app.MapPost("/api/phone/otp", (PhoneOtpBody b) =>
{
    lock (gate)
    {
        if (phoneToken == "" ||
            b.token != phoneToken ||
            DateTime.UtcNow > tokenExpiry)
        {
            return Results.Json(
                new Result(false, "Phone link expired. Generate a new link."));
        }
    }

    return Results.Json(AfterVerify(VerifyOtp(b.code, "Phone page")));
});

app.MapPost("/api/otp/resend", async (HttpContext c) =>
{
    if (!IsLocal(c))
        return Results.Json(new Result(false, "Laptop only."), statusCode: 403);

    lock (gate)
    {
        if (stage != "OtpPending")
            return Results.Json(new Result(false, "Enter your password first."));

        if (DateTime.UtcNow < otpBlockedUntil)
            return Results.Json(new Result(false, "OTP block is active."));
    }

    return Results.Json(await SendNewOtp());
});

app.MapPost("/api/lock", (HttpContext c) =>
{
    if (!IsLocal(c))
        return Results.StatusCode(403);

    Logout("Manual lock");
    return Results.Ok();
});

app.MapPost("/api/logout", (HttpContext c, string? reason) =>
{
    if (!IsLocal(c))
        return Results.StatusCode(403);

    Logout(reason ?? "Unknown");
    return Results.Ok();
});

app.Lifetime.ApplicationStopping.Register(() =>
{
    shuttingDown = true;
    watchdog?.Dispose();

    Logout("Server stopped");

    if (OperatingSystem.IsLinux())
    {
        StopKiosk();
        RestoreShortcuts();
    }

    if (OperatingSystem.IsWindows())
    {
        try
        {
            foreach (var pr in Process.GetProcessesByName("OTPwindow"))
                pr.Kill();
        }
        catch { }
    }
});

void StartPopup()
{
    try
    {
        if (Process.GetProcessesByName("OTPwindow").Length > 0)
            return;

        string root = app.Environment.ContentRootPath;

        string? exe = Path.Combine(AppContext.BaseDirectory, "OTPwindow.exe");

        if (!File.Exists(exe))
        {
            string bin = Path.GetFullPath(Path.Combine(root, "..", "OTPwindow", "bin"));

            exe = Directory.Exists(bin)
                ? Directory.GetFiles(bin, "OTPwindow.exe", SearchOption.AllDirectories)
                    .OrderByDescending(File.GetLastWriteTime)
                    .FirstOrDefault()
                : null;
        }

        if (exe == null)
        {
            Console.WriteLine("[POPUP] OTPwindow.exe not found.");
            return;
        }

        Process.Start(new ProcessStartInfo(exe)
        {
            UseShellExecute = true,
            WorkingDirectory = Path.GetDirectoryName(exe)!
        });
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[POPUP ERROR] {ex.Message}");
    }
}

app.Lifetime.ApplicationStarted.Register(() =>
{
    Console.WriteLine($"[LOG] Log file: {logPath}");

    if (OperatingSystem.IsLinux())
    {
        Log("SERVER_STARTED", $"OS={RuntimeInformation.OSDescription} LOCKMODE={lockMode}");

        RestoreShortcuts();
        StartKiosk();

        if (lockMode)
        {
            watchdog = new System.Threading.Timer(
                _ => KioskWatchdog(),
                null,
                2000,
                1000);
        }

        return;
    }

    StartPopup();
});

app.Run();

record Result(bool success, string message, string? token = null);
record LoginBody(string? username, string? password);
record PhoneBody(string? token, string? password);
record CodeBody(string? code);
record PhoneOtpBody(string? token, string? code);

static class WinAuth
{
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool LogonUser(
        string user,
        string? domain,
        string password,
        int logonType,
        int provider,
        out IntPtr token);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr handle);
}

#pragma warning disable CS0649, CS0169

static class PamAuth
{
    [StructLayout(LayoutKind.Sequential)]
    private struct PamMessage
    {
        public int MsgStyle;
        public IntPtr Msg;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PamResponse
    {
        public IntPtr Resp;
        public int RespRetcode;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PamConv
    {
        public IntPtr Conv;
        public IntPtr AppData;
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int ConvDelegate(
        int numMsg, IntPtr msg, IntPtr resp, IntPtr appData);

    [DllImport("libpam.so.0")]
    private static extern int pam_start(
        string service, string user, ref PamConv conv, out IntPtr handle);

    [DllImport("libpam.so.0")]
    private static extern int pam_authenticate(IntPtr handle, int flags);

    [DllImport("libpam.so.0")]
    private static extern int pam_end(IntPtr handle, int status);

    [DllImport("libc.so.6")]
    private static extern IntPtr calloc(UIntPtr count, UIntPtr size);

    [DllImport("libc.so.6", EntryPoint = "strdup")]
    private static extern IntPtr StrDup(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string s);

    [ThreadStatic]
    private static string? _password;

    private static readonly ConvDelegate ConvFn = Conversation;

    private static int Conversation(
        int numMsg, IntPtr msg, IntPtr resp, IntPtr appData)
    {
        const int PAM_CONV_ERR = 19;

        if (numMsg <= 0)
            return PAM_CONV_ERR;

        int respSize = Marshal.SizeOf<PamResponse>();

        IntPtr arr = calloc(
            (UIntPtr)(uint)numMsg,
            (UIntPtr)(uint)respSize);

        if (arr == IntPtr.Zero)
            return PAM_CONV_ERR;

        for (int i = 0; i < numMsg; i++)
        {
            IntPtr msgPtr = Marshal.ReadIntPtr(msg, i * IntPtr.Size);
            var m = Marshal.PtrToStructure<PamMessage>(msgPtr);

            if (m.MsgStyle == 1 || m.MsgStyle == 2)
            {
                Marshal.WriteIntPtr(
                    arr,
                    i * respSize,
                    StrDup(_password ?? ""));
            }
        }

        Marshal.WriteIntPtr(resp, arr);
        return 0;
    }

    public static bool Check(string user, string password)
    {
        _password = password;
        IntPtr handle = IntPtr.Zero;

        try
        {
            var conv = new PamConv
            {
                Conv = Marshal.GetFunctionPointerForDelegate(ConvFn),
                AppData = IntPtr.Zero
            };

            if (pam_start("login", user, ref conv, out handle) != 0)
                return false;

            return pam_authenticate(handle, 0) == 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[PAM ERROR] {ex.Message}");
            return false;
        }
        finally
        {
            if (handle != IntPtr.Zero)
                pam_end(handle, 0);

            _password = null;
        }
    }
}

record OtpState(int FailedAttempts, DateTime BlockedUntil);