using SecureAuthApp.Data;
using SecureAuthApp.Models;
using Microsoft.EntityFrameworkCore;
using System.Text.Json;

namespace SecureAuthApp.Services
{
    public class AuditService
    {
        private readonly ApplicationDbContext _context;
        private readonly ILogger<AuditService> _logger;

        public AuditService(ApplicationDbContext context, ILogger<AuditService> logger)
        {
            _context = context;
            _logger = logger;
        }

        /// <summary>
        /// Log a user activity to the audit log
        /// </summary>
        public async Task LogActivityAsync(
            int? memberId,
            string activityType,
            string description,
            string? ipAddress,
            string? userAgent,
            string? sessionToken = null,
            string? result = "Success",
            object? additionalDetails = null)
        {
            try
            {
                var auditLog = new AuditLog
                {
                    MemberId = memberId,
                    ActivityType = activityType,
                    Description = description,
                    IpAddress = ipAddress,
                    UserAgent = userAgent,
                    SessionToken = sessionToken,
                    Result = result,
                    Timestamp = DateTime.UtcNow,
                    AdditionalDetails = additionalDetails != null 
                        ? JsonSerializer.Serialize(additionalDetails) 
                        : null
                };

                _context.AuditLogs.Add(auditLog);
                await _context.SaveChangesAsync();

                _logger.LogInformation(
                    "Audit Log: {ActivityType} - {Description} - User: {MemberId} - Result: {Result}",
                    activityType, description, memberId ?? 0, result);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to log audit activity: {ActivityType} - {Description}", 
                    activityType, description);
            }
        }

        /// <summary>
        /// Get audit logs for a specific user
        /// </summary>
        public async Task<List<AuditLog>> GetUserAuditLogsAsync(int memberId, int count = 50)
        {
            return await _context.AuditLogs
                .Where(a => a.MemberId == memberId)
                .OrderByDescending(a => a.Timestamp)
                .Take(count)
                .ToListAsync();
        }

        /// <summary>
        /// Get recent audit logs across all users (admin function)
        /// </summary>
        public async Task<List<AuditLog>> GetRecentAuditLogsAsync(int count = 100)
        {
            return await _context.AuditLogs
                .Include(a => a.Member)
                .OrderByDescending(a => a.Timestamp)
                .Take(count)
                .ToListAsync();
        }

        /// <summary>
        /// Get failed login attempts for security monitoring
        /// </summary>
        public async Task<List<AuditLog>> GetFailedLoginAttemptsAsync(DateTime since)
        {
            return await _context.AuditLogs
                .Where(a => a.ActivityType == "Login" && 
                           a.Result == "Failed" && 
                           a.Timestamp >= since)
                .OrderByDescending(a => a.Timestamp)
                .ToListAsync();
        }

        /// <summary>
        /// Log registration activity
        /// </summary>
        public async Task LogRegistrationAsync(int memberId, string email, string ipAddress, string userAgent)
        {
            await LogActivityAsync(
                memberId,
                "Registration",
                $"New user registered with email: {email}",
                ipAddress,
                userAgent,
                result: "Success",
                additionalDetails: new { Email = email }
            );
        }

        /// <summary>
        /// Log successful login
        /// </summary>
        public async Task LogLoginSuccessAsync(int memberId, string email, string ipAddress, string userAgent, string sessionToken)
        {
            await LogActivityAsync(
                memberId,
                "Login",
                $"User logged in successfully: {email}",
                ipAddress,
                userAgent,
                sessionToken,
                "Success",
                new { Email = email }
            );
        }

        /// <summary>
        /// Log failed login attempt
        /// </summary>
        public async Task LogLoginFailureAsync(string email, string reason, string ipAddress, string userAgent)
        {
            await LogActivityAsync(
                null, // No member ID for failed login
                "Login",
                $"Failed login attempt for email: {email}. Reason: {reason}",
                ipAddress,
                userAgent,
                result: "Failed",
                additionalDetails: new { Email = email, Reason = reason }
            );
        }

        /// <summary>
        /// Log account lockout
        /// </summary>
        public async Task LogAccountLockoutAsync(int memberId, string email, DateTime lockedUntil, string ipAddress, string userAgent)
        {
            await LogActivityAsync(
                memberId,
                "AccountLockout",
                $"Account locked due to multiple failed login attempts: {email}. Locked until {lockedUntil:yyyy-MM-dd HH:mm:ss} UTC",
                ipAddress,
                userAgent,
                result: "Locked",
                additionalDetails: new { Email = email, LockedUntil = lockedUntil }
            );
        }

        /// <summary>
        /// Log logout activity
        /// </summary>
        public async Task LogLogoutAsync(int memberId, string email, string ipAddress, string userAgent, string sessionToken)
        {
            await LogActivityAsync(
                memberId,
                "Logout",
                $"User logged out: {email}",
                ipAddress,
                userAgent,
                sessionToken,
                "Success",
                new { Email = email }
            );
        }

        /// <summary>
        /// Log session timeout
        /// </summary>
        public async Task LogSessionTimeoutAsync(int memberId, string reason, string sessionToken)
        {
            await LogActivityAsync(
                memberId,
                "SessionTimeout",
                $"Session expired: {reason}",
                null,
                null,
                sessionToken,
                "Expired",
                new { Reason = reason }
            );
        }

        /// <summary>
        /// Log data access (viewing dashboard/sensitive data)
        /// </summary>
        public async Task LogDataAccessAsync(int memberId, string dataType, string ipAddress, string userAgent, string sessionToken)
        {
            await LogActivityAsync(
                memberId,
                "DataAccess",
                $"User accessed {dataType}",
                ipAddress,
                userAgent,
                sessionToken,
                "Success",
                new { DataType = dataType }
            );
        }

        /// <summary>
        /// Log session creation
        /// </summary>
        public async Task LogSessionCreatedAsync(int memberId, string sessionToken, string deviceIdentifier, string ipAddress, string userAgent)
        {
            await LogActivityAsync(
                memberId,
                "SessionCreated",
                "New session created",
                ipAddress,
                userAgent,
                sessionToken,
                "Success",
                new { DeviceIdentifier = deviceIdentifier }
            );
        }

        /// <summary>
        /// Log multiple session detection
        /// </summary>
        public async Task LogMultipleSessionDetectionAsync(int memberId, int sessionCount, string ipAddress, string userAgent)
        {
            await LogActivityAsync(
                memberId,
                "MultipleSessionDetected",
                $"Multiple active sessions detected: {sessionCount} sessions",
                ipAddress,
                userAgent,
                result: "Warning",
                additionalDetails: new { SessionCount = sessionCount }
            );
        }
    }
}
