using Microsoft.EntityFrameworkCore;
using SecureAuthApp.Data;
using SecureAuthApp.Models;
using System.Security.Cryptography;

namespace SecureAuthApp.Services
{
    public class PasswordResetService
    {
        private readonly ApplicationDbContext _context;
        private readonly EmailService _emailService;
        private readonly PasswordService _passwordService;
        private readonly PasswordHistoryService _passwordHistoryService;
        private readonly AuditService _auditService;
        private readonly IConfiguration _configuration;
        private readonly ILogger<PasswordResetService> _logger;
        private const int TokenExpirationMinutes = 1;

        public PasswordResetService(
            ApplicationDbContext context,
            EmailService emailService,
            PasswordService passwordService,
            PasswordHistoryService passwordHistoryService,
            AuditService auditService,
            IConfiguration configuration,
            ILogger<PasswordResetService> logger)
        {
            _context = context;
            _emailService = emailService;
            _passwordService = passwordService;
            _passwordHistoryService = passwordHistoryService;
            _auditService = auditService;
            _configuration = configuration;
            _logger = logger;
        }

        /// <summary>
        /// Generates a secure password reset token
        /// </summary>
        private string GenerateSecureToken()
        {
            var randomBytes = new byte[64];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(randomBytes);
            }
            return Convert.ToBase64String(randomBytes).Replace("+", "-").Replace("/", "_");
        }

        /// <summary>
        /// Initiates password reset process
        /// </summary>
        public async Task<(bool Success, string Message)> RequestPasswordResetAsync(string email, string ipAddress, string? baseUrl = null)
        {
            try
            {
                var member = await _context.Members
                    .FirstOrDefaultAsync(m => m.Email == email);

                // Always return success to prevent email enumeration
                if (member == null)
                {
                    _logger.LogWarning("Password reset requested for non-existent email: {Email} from IP: {IpAddress}", 
                        email, ipAddress);
                    return (true, "If an account exists with this email, you will receive a password reset link.");
                }

                // Check if user is locked out
                if (member.AccountLockedUntil.HasValue && member.AccountLockedUntil.Value > DateTime.UtcNow)
                {
                    await _auditService.LogActivityAsync(
                        member.Id,
                        AuditActivityType.PasswordResetRequested,
                        "Password reset requested while account locked",
                        ipAddress,
                        null,
                        null,
                        "Blocked"
                    );
                    return (true, "If an account exists with this email, you will receive a password reset link.");
                }

                // Invalidate any existing tokens for this user
                var existingTokens = await _context.PasswordResetTokens
                    .Where(t => t.MemberId == member.Id && !t.IsUsed && t.ExpiresAt > DateTime.UtcNow)
                    .ToListAsync();

                foreach (var token in existingTokens)
                {
                    token.IsUsed = true;
                    token.UsedAt = DateTime.UtcNow;
                }

                // Generate new token
                var resetToken = GenerateSecureToken();
                var passwordResetToken = new PasswordResetToken
                {
                    MemberId = member.Id,
                    Token = resetToken,
                    CreatedAt = DateTime.UtcNow,
                    ExpiresAt = DateTime.UtcNow.AddMinutes(TokenExpirationMinutes),
                    IsUsed = false,
                    IpAddress = ipAddress
                };

                _context.PasswordResetTokens.Add(passwordResetToken);
                await _context.SaveChangesAsync();

                // Send reset email
                baseUrl = baseUrl ?? _configuration["AppSettings:BaseUrl"] ?? "https://localhost:7123";
                var resetLink = $"{baseUrl}/Account/ResetPassword?token={resetToken}";
                
                var emailSent = await _emailService.SendPasswordResetEmailAsync(
                    email,
                    resetLink,
                    "User" // We could decrypt firstname but keeping it simple
                );

                if (!emailSent)
                {
                    _logger.LogError("Failed to send password reset email to: {Email}", email);
                }

                await _auditService.LogActivityAsync(
                    member.Id,
                    AuditActivityType.PasswordResetRequested,
                    "Password reset requested",
                    ipAddress,
                    null,
                    null,
                    "Success"
                );

                return (true, "If an account exists with this email, you will receive a password reset link.");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error requesting password reset for email: {Email}", email);
                return (false, "An error occurred. Please try again later.");
            }
        }

        /// <summary>
        /// Validates password reset token
        /// </summary>
        public async Task<(bool IsValid, int? MemberId, string Message)> ValidateResetTokenAsync(string token)
        {
            try
            {
                var resetToken = await _context.PasswordResetTokens
                    .Include(t => t.Member)
                    .FirstOrDefaultAsync(t => t.Token == token);

                if (resetToken == null)
                {
                    return (false, null, "Invalid or expired reset link.");
                }

                if (resetToken.IsUsed)
                {
                    return (false, null, "This reset link has already been used.");
                }

                if (resetToken.ExpiresAt < DateTime.UtcNow)
                {
                    return (false, null, "This reset link has expired. Please request a new one.");
                }

                return (true, resetToken.MemberId, "Token is valid.");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error validating reset token");
                return (false, null, "An error occurred validating the token.");
            }
        }

        /// <summary>
        /// Resets password using token
        /// </summary>
        public async Task<(bool Success, string Message)> ResetPasswordAsync(
            string token, 
            string newPassword,
            string ipAddress,
            string userAgent)
        {
            try
            {
                var validation = await ValidateResetTokenAsync(token);
                if (!validation.IsValid || !validation.MemberId.HasValue)
                {
                    return (false, validation.Message);
                }

                var member = await _context.Members.FindAsync(validation.MemberId.Value);
                if (member == null)
                {
                    return (false, "Member not found.");
                }

                // Check if password is being reused
                var isReused = await _passwordHistoryService.IsPasswordReusedAsync(member.Id, newPassword);
                if (isReused)
                {
                    return (false, "Cannot reuse any of your last 2 passwords. Please choose a different password.");
                }

                // Store current password in history before changing
                await _passwordHistoryService.AddPasswordToHistoryAsync(member.Id, member.Password);

                // Hash new password
                member.Password = _passwordService.HashPassword(newPassword);
                member.LastPasswordChange = DateTime.UtcNow;
                member.PasswordExpiresAt = DateTime.UtcNow.AddDays(90); // 90-day expiration

                // Mark token as used
                var resetToken = await _context.PasswordResetTokens
                    .FirstOrDefaultAsync(t => t.Token == token);
                
                if (resetToken != null)
                {
                    resetToken.IsUsed = true;
                    resetToken.UsedAt = DateTime.UtcNow;
                }

                // Clear any account lockout
                member.FailedLoginAttempts = 0;
                member.AccountLockedUntil = null;

                await _context.SaveChangesAsync();

                // Send notification email
                await _emailService.SendPasswordChangedNotificationAsync(
                    member.Email,
                    "User",
                    ipAddress
                );

                await _auditService.LogActivityAsync(
                    member.Id,
                    AuditActivityType.PasswordResetCompleted,
                    "Password reset completed using email link",
                    ipAddress,
                    userAgent,
                    null,
                    "Success"
                );

                _logger.LogInformation("Password reset successful for member ID: {MemberId}", member.Id);

                return (true, "Password has been reset successfully. You can now log in with your new password.");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error resetting password");
                return (false, "An error occurred resetting your password. Please try again.");
            }
        }

        /// <summary>
        /// Cleans up expired password reset tokens
        /// </summary>
        public async Task CleanupExpiredTokensAsync()
        {
            try
            {
                var expiredTokens = await _context.PasswordResetTokens
                    .Where(t => t.ExpiresAt < DateTime.UtcNow || t.IsUsed)
                    .Where(t => t.CreatedAt < DateTime.UtcNow.AddDays(-7)) // Keep for 7 days for audit
                    .ToListAsync();

                if (expiredTokens.Any())
                {
                    _context.PasswordResetTokens.RemoveRange(expiredTokens);
                    await _context.SaveChangesAsync();
                    _logger.LogInformation("Cleaned up {Count} expired password reset tokens", expiredTokens.Count);
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error cleaning up expired password reset tokens");
            }
        }
    }
}
