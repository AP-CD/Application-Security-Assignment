using Microsoft.EntityFrameworkCore;
using SecureAuthApp.Data;
using SecureAuthApp.Models;

namespace SecureAuthApp.Services
{
    public class PasswordHistoryService
    {
        private readonly ApplicationDbContext _context;
        private readonly PasswordService _passwordService;
        private readonly AuditService _auditService;
        private const int MaxPasswordHistory = 2; // Store last 2 passwords
        private const int MinPasswordAgeMinutes = 1; // Cannot change password within 1 minute
        private const int MaxPasswordAgeDays = 90; // Must change password after 90 days

        public PasswordHistoryService(
            ApplicationDbContext context,
            PasswordService passwordService,
            AuditService auditService)
        {
            _context = context;
            _passwordService = passwordService;
            _auditService = auditService;
        }

        /// <summary>
        /// Checks if a password has been used recently
        /// </summary>
        public async Task<bool> IsPasswordReusedAsync(int memberId, string newPassword)
        {
            // First check if the new password matches the current password
            var member = await _context.Members.FindAsync(memberId);
            if (member != null && _passwordService.VerifyPassword(newPassword, member.Password))
            {
                return true; // Cannot reuse current password
            }

            // Then check password history
            var recentPasswords = await _context.PasswordHistories
                .Where(ph => ph.MemberId == memberId)
                .OrderByDescending(ph => ph.CreatedAt)
                .Take(MaxPasswordHistory)
                .Select(ph => ph.PasswordHash)
                .ToListAsync();

            foreach (var oldPasswordHash in recentPasswords)
            {
                if (_passwordService.VerifyPassword(newPassword, oldPasswordHash))
                {
                    return true; // Password has been used before
                }
            }

            return false;
        }

        /// <summary>
        /// Adds current password to history before changing
        /// </summary>
        public async Task AddPasswordToHistoryAsync(int memberId, string currentPasswordHash)
        {
            var passwordHistory = new PasswordHistory
            {
                MemberId = memberId,
                PasswordHash = currentPasswordHash,
                CreatedAt = DateTime.UtcNow
            };

            _context.PasswordHistories.Add(passwordHistory);
            await _context.SaveChangesAsync();

            // Keep only the last MaxPasswordHistory entries
            await CleanupOldPasswordHistoryAsync(memberId);
        }

        /// <summary>
        /// Validates if password can be changed (minimum age check)
        /// </summary>
        public async Task<(bool CanChange, string ErrorMessage)> CanChangePasswordAsync(int memberId)
        {
            var member = await _context.Members.FindAsync(memberId);
            if (member == null)
            {
                return (false, "Member not found.");
            }

            // Check minimum password age
            if (member.LastPasswordChange.HasValue)
            {
                var timeSinceLastChange = DateTime.UtcNow - member.LastPasswordChange.Value;
                if (timeSinceLastChange.TotalMinutes < MinPasswordAgeMinutes)
                {
                    var remainingSeconds = (int)(MinPasswordAgeMinutes * 60 - timeSinceLastChange.TotalSeconds);
                    return (false, $"Password was recently changed. Please wait {remainingSeconds} seconds before changing again.");
                }
            }

            return (true, string.Empty);
        }

        /// <summary>
        /// Checks if password has expired (maximum age check)
        /// </summary>
        public bool IsPasswordExpired(Member member)
        {
            if (member.PasswordExpiresAt.HasValue)
            {
                return DateTime.UtcNow >= member.PasswordExpiresAt.Value;
            }

            // If no expiration date set, check LastPasswordChange
            if (member.LastPasswordChange.HasValue)
            {
                var daysSinceChange = (DateTime.UtcNow - member.LastPasswordChange.Value).TotalDays;
                return daysSinceChange >= MaxPasswordAgeDays;
            }

            return false;
        }

        /// <summary>
        /// Gets days until password expires
        /// </summary>
        public int GetDaysUntilPasswordExpires(Member member)
        {
            if (member.PasswordExpiresAt.HasValue)
            {
                var daysRemaining = (member.PasswordExpiresAt.Value - DateTime.UtcNow).TotalDays;
                return (int)Math.Max(0, daysRemaining);
            }

            if (member.LastPasswordChange.HasValue)
            {
                var daysSinceChange = (DateTime.UtcNow - member.LastPasswordChange.Value).TotalDays;
                var daysRemaining = MaxPasswordAgeDays - daysSinceChange;
                return (int)Math.Max(0, daysRemaining);
            }

            return MaxPasswordAgeDays;
        }

        /// <summary>
        /// Updates member's password with history tracking
        /// </summary>
        public async Task<(bool Success, string ErrorMessage)> ChangePasswordAsync(
            int memberId, 
            string currentPassword, 
            string newPassword,
            string? ipAddress = null,
            string? userAgent = null)
        {
            var member = await _context.Members.FindAsync(memberId);
            if (member == null)
            {
                return (false, "Member not found.");
            }

            // Verify current password
            if (!_passwordService.VerifyPassword(currentPassword, member.Password))
            {
                await _auditService.LogActivityAsync(
                    memberId,
                    AuditActivityType.PasswordChangeFailed,
                    "Failed password change attempt - incorrect current password",
                    ipAddress,
                    userAgent,
                    null,
                    "Failed"
                );
                return (false, "Current password is incorrect.");
            }

            // Check minimum password age
            var canChange = await CanChangePasswordAsync(memberId);
            if (!canChange.CanChange)
            {
                await _auditService.LogActivityAsync(
                    memberId,
                    AuditActivityType.PasswordChangeFailed,
                    $"Failed password change attempt - {canChange.ErrorMessage}",
                    ipAddress,
                    userAgent,
                    null,
                    "Failed"
                );
                return (false, canChange.ErrorMessage);
            }

            // Check password reuse
            if (await IsPasswordReusedAsync(memberId, newPassword))
            {
                await _auditService.LogActivityAsync(
                    memberId,
                    AuditActivityType.PasswordChangeFailed,
                    "Failed password change attempt - password reused",
                    ipAddress,
                    userAgent,
                    null,
                    "Failed"
                );
                return (false, "Cannot reuse your current password or any of your last 2 passwords.");
            }

            // Add current password to history
            await AddPasswordToHistoryAsync(memberId, member.Password);

            // Hash and update new password
            member.Password = _passwordService.HashPassword(newPassword);
            member.LastPasswordChange = DateTime.UtcNow;
            member.PasswordExpiresAt = DateTime.UtcNow.AddDays(MaxPasswordAgeDays);

            await _context.SaveChangesAsync();

            await _auditService.LogActivityAsync(
                memberId,
                AuditActivityType.PasswordChanged,
                "Password changed successfully",
                ipAddress,
                userAgent,
                null,
                "Success"
            );

            return (true, "Password changed successfully.");
        }

        /// <summary>
        /// Removes old password history entries beyond MaxPasswordHistory
        /// </summary>
        private async Task CleanupOldPasswordHistoryAsync(int memberId)
        {
            var oldPasswords = await _context.PasswordHistories
                .Where(ph => ph.MemberId == memberId)
                .OrderByDescending(ph => ph.CreatedAt)
                .Skip(MaxPasswordHistory)
                .ToListAsync();

            if (oldPasswords.Any())
            {
                _context.PasswordHistories.RemoveRange(oldPasswords);
                await _context.SaveChangesAsync();
            }
        }

        /// <summary>
        /// Get password policy information
        /// </summary>
        public (int MaxHistory, int MinAgeMinutes, int MaxAgeDays) GetPasswordPolicy()
        {
            return (MaxPasswordHistory, MinPasswordAgeMinutes, MaxPasswordAgeDays);
        }

        /// <summary>
        /// Get member by ID
        /// </summary>
        public async Task<Member?> GetMemberAsync(int memberId)
        {
            return await _context.Members.FindAsync(memberId);
        }
    }
}
