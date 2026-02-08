using Microsoft.EntityFrameworkCore;
using SecureAuthApp.Data;
using SecureAuthApp.Models;
using System.Security.Cryptography;
using System.Text;

namespace SecureAuthApp.Services
{
    public class TwoFactorAuthService
    {
        private readonly ApplicationDbContext _context;
        private readonly EncryptionService _encryptionService;
        private readonly EmailService _emailService;
        private readonly AuditService _auditService;
        private readonly ILogger<TwoFactorAuthService> _logger;
        private const int BackupCodeCount = 10;
        private const int MaxFailedAttempts = 5;
        private const int LockoutMinutes = 2;

        public TwoFactorAuthService(
            ApplicationDbContext context,
            EncryptionService encryptionService,
            EmailService emailService,
            AuditService auditService,
            ILogger<TwoFactorAuthService> logger)
        {
            _context = context;
            _encryptionService = encryptionService;
            _emailService = emailService;
            _auditService = auditService;
            _logger = logger;
        }

        /// <summary>
        /// Generates a secure random secret key for TOTP
        /// </summary>
        private string GenerateSecretKey()
        {
            var bytes = new byte[20]; // 160-bit secret
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(bytes);
            }
            // Return Base32 encoded secret for TOTP compatibility
            return Base32Encode(bytes);
        }

        /// <summary>
        /// Base32 encoding for TOTP secret keys (RFC 4648)
        /// </summary>
        private string Base32Encode(byte[] data)
        {
            const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
            var result = new StringBuilder();
            int bits = 0;
            int value = 0;

            foreach (var b in data)
            {
                value = (value << 8) | b;
                bits += 8;

                while (bits >= 5)
                {
                    bits -= 5;
                    result.Append(alphabet[(value >> bits) & 0x1F]);
                }
            }

            if (bits > 0)
            {
                result.Append(alphabet[(value << (5 - bits)) & 0x1F]);
            }

            return result.ToString();
        }

        /// <summary>
        /// Base32 decoding for TOTP secret keys (RFC 4648)
        /// </summary>
        private byte[] Base32Decode(string encoded)
        {
            const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
            encoded = encoded.ToUpperInvariant().TrimEnd('=');

            var result = new List<byte>();
            int bits = 0;
            int value = 0;

            foreach (var c in encoded)
            {
                var index = alphabet.IndexOf(c);
                if (index < 0) continue;

                value = (value << 5) | index;
                bits += 5;

                if (bits >= 8)
                {
                    bits -= 8;
                    result.Add((byte)(value >> bits));
                    value &= (1 << bits) - 1;
                }
            }

            return result.ToArray();
        }

        /// <summary>
        /// Generates backup codes for recovery
        /// </summary>
        private List<string> GenerateBackupCodes()
        {
            var codes = new List<string>();
            using (var rng = RandomNumberGenerator.Create())
            {
                for (int i = 0; i < BackupCodeCount; i++)
                {
                    var bytes = new byte[4];
                    rng.GetBytes(bytes);
                    var code = BitConverter.ToUInt32(bytes, 0) % 1000000; // 6-digit code
                    codes.Add(code.ToString("D6"));
                }
            }
            return codes;
        }

        /// <summary>
        /// Sets up 2FA for a user
        /// </summary>
        public async Task<(bool Success, string SecretKey, List<string> BackupCodes, string QrCodeUrl, string Message)> SetupTwoFactorAsync(
            int memberId,
            string ipAddress,
            string userAgent)
        {
            try
            {
                var member = await _context.Members.FindAsync(memberId);
                if (member == null)
                {
                    return (false, "", new List<string>(), "", "Member not found.");
                }

                // Check if already exists
                var existing2FA = await _context.TwoFactorAuths
                    .FirstOrDefaultAsync(t => t.MemberId == memberId);

                var secretKey = GenerateSecretKey();
                var backupCodes = GenerateBackupCodes();
                var encryptedBackupCodes = _encryptionService.Encrypt(string.Join(",", backupCodes));

                if (existing2FA != null)
                {
                    // Update existing
                    existing2FA.SecretKey = _encryptionService.Encrypt(secretKey);
                    existing2FA.BackupCodes = encryptedBackupCodes;
                    existing2FA.IsEnabled = false; // Not enabled until verified
                    existing2FA.FailedAttempts = 0;
                    existing2FA.LastFailedAttempt = null;
                }
                else
                {
                    // Create new
                    var twoFactorAuth = new TwoFactorAuth
                    {
                        MemberId = memberId,
                        SecretKey = _encryptionService.Encrypt(secretKey),
                        BackupCodes = encryptedBackupCodes,
                        IsEnabled = false,
                        FailedAttempts = 0
                    };
                    _context.TwoFactorAuths.Add(twoFactorAuth);
                }

                await _context.SaveChangesAsync();

                // Generate QR code URL (for Google Authenticator, Microsoft Authenticator, etc.)
                var appName = "SecureAuthApp";
                var otpAuthUrl = $"otpauth://totp/{Uri.EscapeDataString(appName)}:{Uri.EscapeDataString(member.Email)}?secret={secretKey}&issuer={Uri.EscapeDataString(appName)}";
                
                // Generate QR code image URL using QR Server API (more reliable than Google Charts)
                var qrCodeUrl = $"https://api.qrserver.com/v1/create-qr-code/?size=250x250&data={Uri.EscapeDataString(otpAuthUrl)}";

                await _auditService.LogActivityAsync(
                    memberId,
                    AuditActivityType.TwoFactorEnabled,
                    "2FA setup initiated",
                    ipAddress,
                    userAgent,
                    null,
                    "Success"
                );

                return (true, secretKey, backupCodes, qrCodeUrl, "2FA setup initiated. Please scan the QR code.");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error setting up 2FA for member: {MemberId}", memberId);
                return (false, "", new List<string>(), "", "An error occurred setting up 2FA.");
            }
        }

        /// <summary>
        /// Verifies TOTP code and enables 2FA
        /// </summary>
        public async Task<(bool Success, string Message)> VerifyAndEnableTwoFactorAsync(
            int memberId,
            string code,
            string ipAddress,
            string userAgent)
        {
            try
            {
                var twoFactorAuth = await _context.TwoFactorAuths
                    .FirstOrDefaultAsync(t => t.MemberId == memberId);

                if (twoFactorAuth == null)
                {
                    return (false, "2FA not set up for this account.");
                }

                // Check if locked out
                if (twoFactorAuth.FailedAttempts >= MaxFailedAttempts &&
                    twoFactorAuth.LastFailedAttempt.HasValue &&
                    twoFactorAuth.LastFailedAttempt.Value.AddMinutes(LockoutMinutes) > DateTime.UtcNow)
                {
                    var remainingMinutes = (int)(twoFactorAuth.LastFailedAttempt.Value.AddMinutes(LockoutMinutes) - DateTime.UtcNow).TotalMinutes + 1;
                    return (false, $"Too many failed attempts. Please try again in {remainingMinutes} minute(s).");
                }

                // Reset failed attempts if lockout expired
                if (twoFactorAuth.FailedAttempts >= MaxFailedAttempts &&
                    twoFactorAuth.LastFailedAttempt.HasValue &&
                    twoFactorAuth.LastFailedAttempt.Value.AddMinutes(LockoutMinutes) <= DateTime.UtcNow)
                {
                    twoFactorAuth.FailedAttempts = 0;
                }

                var secretKey = _encryptionService.Decrypt(twoFactorAuth.SecretKey);
                var isValid = VerifyTOTP(secretKey, code);

                if (isValid)
                {
                    twoFactorAuth.IsEnabled = true;
                    twoFactorAuth.EnabledAt = DateTime.UtcNow;
                    twoFactorAuth.FailedAttempts = 0;
                    twoFactorAuth.LastFailedAttempt = null;

                    var member = await _context.Members.FindAsync(memberId);
                    if (member != null)
                    {
                        member.TwoFactorEnabled = true;
                    }

                    await _context.SaveChangesAsync();

                    // Send confirmation email
                    if (member != null)
                    {
                        await _emailService.SendTwoFactorSetupEmailAsync(member.Email, "User");
                    }

                    await _auditService.LogActivityAsync(
                        memberId,
                        AuditActivityType.TwoFactorEnabled,
                        "2FA enabled successfully",
                        ipAddress,
                        userAgent,
                        null,
                        "Success"
                    );

                    return (true, "Two-factor authentication enabled successfully!");
                }
                else
                {
                    twoFactorAuth.FailedAttempts++;
                    twoFactorAuth.LastFailedAttempt = DateTime.UtcNow;
                    await _context.SaveChangesAsync();

                    await _auditService.LogActivityAsync(
                        memberId,
                        AuditActivityType.TwoFactorFailed,
                        $"Failed 2FA verification attempt ({twoFactorAuth.FailedAttempts}/{MaxFailedAttempts})",
                        ipAddress,
                        userAgent,
                        null,
                        "Failed"
                    );

                    var remainingAttempts = MaxFailedAttempts - twoFactorAuth.FailedAttempts;
                    return (false, $"Invalid verification code. {remainingAttempts} attempt(s) remaining.");
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error verifying 2FA code for member: {MemberId}", memberId);
                return (false, "An error occurred verifying the code.");
            }
        }

        /// <summary>
        /// Verifies TOTP code during login
        /// </summary>
        public async Task<(bool Success, string Message)> VerifyTwoFactorCodeAsync(
            int memberId,
            string code,
            string ipAddress,
            string userAgent)
        {
            try
            {
                var twoFactorAuth = await _context.TwoFactorAuths
                    .FirstOrDefaultAsync(t => t.MemberId == memberId && t.IsEnabled);

                if (twoFactorAuth == null)
                {
                    return (false, "2FA not enabled for this account.");
                }

                // Check if locked out
                if (twoFactorAuth.FailedAttempts >= MaxFailedAttempts &&
                    twoFactorAuth.LastFailedAttempt.HasValue &&
                    twoFactorAuth.LastFailedAttempt.Value.AddMinutes(LockoutMinutes) > DateTime.UtcNow)
                {
                    var remainingMinutes = (int)(twoFactorAuth.LastFailedAttempt.Value.AddMinutes(LockoutMinutes) - DateTime.UtcNow).TotalMinutes + 1;
                    return (false, $"Too many failed attempts. Please try again in {remainingMinutes} minute(s).");
                }

                // Reset failed attempts if lockout expired
                if (twoFactorAuth.FailedAttempts >= MaxFailedAttempts)
                {
                    twoFactorAuth.FailedAttempts = 0;
                }

                var secretKey = _encryptionService.Decrypt(twoFactorAuth.SecretKey);
                
                // Try TOTP first
                if (VerifyTOTP(secretKey, code))
                {
                    twoFactorAuth.FailedAttempts = 0;
                    twoFactorAuth.LastFailedAttempt = null;
                    await _context.SaveChangesAsync();

                    await _auditService.LogActivityAsync(
                        memberId,
                        AuditActivityType.TwoFactorVerified,
                        "2FA code verified successfully",
                        ipAddress,
                        userAgent,
                        null,
                        "Success"
                    );

                    return (true, "Verification successful.");
                }

                // Try backup codes
                var backupCodesEncrypted = twoFactorAuth.BackupCodes;
                if (!string.IsNullOrEmpty(backupCodesEncrypted))
                {
                    var backupCodesDecrypted = _encryptionService.Decrypt(backupCodesEncrypted);
                    var backupCodes = backupCodesDecrypted.Split(',').ToList();

                    if (backupCodes.Contains(code))
                    {
                        // Remove used backup code
                        backupCodes.Remove(code);
                        twoFactorAuth.BackupCodes = _encryptionService.Encrypt(string.Join(",", backupCodes));
                        twoFactorAuth.FailedAttempts = 0;
                        twoFactorAuth.LastFailedAttempt = null;
                        await _context.SaveChangesAsync();

                        await _auditService.LogActivityAsync(
                            memberId,
                            AuditActivityType.TwoFactorVerified,
                            "2FA backup code used successfully",
                            ipAddress,
                            userAgent,
                            null,
                            "Success"
                        );

                        return (true, $"Backup code accepted. You have {backupCodes.Count} backup code(s) remaining.");
                    }
                }

                // Failed verification
                twoFactorAuth.FailedAttempts++;
                twoFactorAuth.LastFailedAttempt = DateTime.UtcNow;
                await _context.SaveChangesAsync();

                await _auditService.LogActivityAsync(
                    memberId,
                    AuditActivityType.TwoFactorFailed,
                    $"Failed 2FA login attempt ({twoFactorAuth.FailedAttempts}/{MaxFailedAttempts})",
                    ipAddress,
                    userAgent,
                    null,
                    "Failed"
                );

                var remaining = MaxFailedAttempts - twoFactorAuth.FailedAttempts;
                return (false, $"Invalid code. {remaining} attempt(s) remaining.");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error verifying 2FA code during login for member: {MemberId}", memberId);
                return (false, "An error occurred verifying the code.");
            }
        }

        /// <summary>
        /// Disables 2FA for a user
        /// </summary>
        public async Task<(bool Success, string Message)> DisableTwoFactorAsync(
            int memberId,
            string password,
            string ipAddress,
            string userAgent)
        {
            try
            {
                var member = await _context.Members.FindAsync(memberId);
                if (member == null)
                {
                    return (false, "Member not found.");
                }

                // Verify password for security
                var passwordService = new PasswordService();
                if (!passwordService.VerifyPassword(password, member.Password))
                {
                    return (false, "Incorrect password.");
                }

                var twoFactorAuth = await _context.TwoFactorAuths
                    .FirstOrDefaultAsync(t => t.MemberId == memberId);

                if (twoFactorAuth != null)
                {
                    _context.TwoFactorAuths.Remove(twoFactorAuth);
                }

                member.TwoFactorEnabled = false;
                await _context.SaveChangesAsync();

                await _auditService.LogActivityAsync(
                    memberId,
                    AuditActivityType.TwoFactorDisabled,
                    "2FA disabled",
                    ipAddress,
                    userAgent,
                    null,
                    "Success"
                );

                return (true, "Two-factor authentication has been disabled.");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error disabling 2FA for member: {MemberId}", memberId);
                return (false, "An error occurred disabling 2FA.");
            }
        }

        /// <summary>
        /// Verifies TOTP code using RFC 6238
        /// </summary>
        private bool VerifyTOTP(string secretKey, string code, int timeStep = 30, int window = 1)
        {
            if (string.IsNullOrEmpty(code) || code.Length != 6)
                return false;

            var unixTime = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var timeCounter = unixTime / timeStep;

            // Check current time and +/- window (to account for time drift)
            for (long i = -window; i <= window; i++)
            {
                var totp = GenerateTOTP(secretKey, timeCounter + i);
                if (totp == code)
                    return true;
            }

            return false;
        }

        /// <summary>
        /// Generates TOTP code
        /// </summary>
        private string GenerateTOTP(string secretKey, long timeCounter)
        {
            var keyBytes = Base32Decode(secretKey);
            var counterBytes = BitConverter.GetBytes(timeCounter);
            if (BitConverter.IsLittleEndian)
                Array.Reverse(counterBytes);

            using (var hmac = new HMACSHA1(keyBytes))
            {
                var hash = hmac.ComputeHash(counterBytes);
                var offset = hash[hash.Length - 1] & 0x0F;
                var binary = ((hash[offset] & 0x7F) << 24) |
                            ((hash[offset + 1] & 0xFF) << 16) |
                            ((hash[offset + 2] & 0xFF) << 8) |
                            (hash[offset + 3] & 0xFF);

                var otp = binary % 1000000;
                return otp.ToString("D6");
            }
        }

        /// <summary>
        /// Gets 2FA status for a user
        /// </summary>
        public async Task<bool> IsTwoFactorEnabledAsync(int memberId)
        {
            var member = await _context.Members.FindAsync(memberId);
            return member?.TwoFactorEnabled ?? false;
        }

        /// <summary>
        /// Gets backup codes for display (returns count and partial codes)
        /// </summary>
        public async Task<(bool Success, int RemainingCodes, string Message)> GetBackupCodesStatusAsync(int memberId)
        {
            try
            {
                var twoFactorAuth = await _context.TwoFactorAuths
                    .FirstOrDefaultAsync(t => t.MemberId == memberId && t.IsEnabled);

                if (twoFactorAuth == null)
                {
                    return (false, 0, "2FA not enabled.");
                }

                if (string.IsNullOrEmpty(twoFactorAuth.BackupCodes))
                {
                    return (true, 0, "No backup codes remaining.");
                }

                var backupCodesDecrypted = _encryptionService.Decrypt(twoFactorAuth.BackupCodes);
                var codeCount = backupCodesDecrypted.Split(',', StringSplitOptions.RemoveEmptyEntries).Length;

                return (true, codeCount, $"You have {codeCount} backup code(s) remaining.");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error getting backup codes status for member: {MemberId}", memberId);
                return (false, 0, "Error retrieving backup codes status.");
            }
        }
    }
}
