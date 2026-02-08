using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using SecureAuthApp.Data;
using SecureAuthApp.Models;

namespace SecureAuthApp.Services
{
    public class SessionManagementService
    {
        private readonly ApplicationDbContext _context;
        private readonly ILogger<SessionManagementService> _logger;
        private readonly int _sessionTimeoutMinutes = 30;
        private readonly int _absoluteTimeoutMinutes = 480; // 8 hours

        public SessionManagementService(
            ApplicationDbContext context,
            ILogger<SessionManagementService> logger)
        {
            _context = context;
            _logger = logger;
        }

        /// <summary>
        /// Creates a new secure session for the user
        /// </summary>
        public async Task<UserSession> CreateSessionAsync(int memberId, string ipAddress, string userAgent)
        {
            // Generate secure session token
            var sessionToken = GenerateSecureToken();

            // Create device identifier based on user agent
            var deviceIdentifier = GenerateDeviceIdentifier(userAgent);

            // Allow multiple concurrent sessions - do not invalidate existing sessions
            // Users can manage their own sessions via the Sessions page

            // Create new session
            var session = new UserSession
            {
                MemberId = memberId,
                SessionToken = sessionToken,
                CreatedAt = DateTime.UtcNow,
                ExpiresAt = DateTime.UtcNow.AddMinutes(_absoluteTimeoutMinutes),
                LastActivity = DateTime.UtcNow,
                IsActive = true,
                IpAddress = ipAddress,
                UserAgent = userAgent,
                DeviceIdentifier = deviceIdentifier
            };

            _context.UserSessions.Add(session);
            await _context.SaveChangesAsync();

            _logger.LogInformation("New session created for MemberId: {MemberId}, Device: {Device}", 
                memberId, deviceIdentifier);

            return session;
        }

        /// <summary>
        /// Validates session and checks for timeout
        /// </summary>
        public async Task<(bool IsValid, string? Reason)> ValidateSessionAsync(string sessionToken)
        {
            // Use AsNoTracking to ensure we get fresh data from database (not cached)
            var session = await _context.UserSessions
                .AsNoTracking()
                .FirstOrDefaultAsync(s => s.SessionToken == sessionToken);

            if (session == null)
            {
                _logger.LogWarning("Session token not found: {Token}", sessionToken.Substring(0, Math.Min(10, sessionToken.Length)));
                return (false, "Session not found or inactive");
            }

            // Check if session was logged out
            if (!session.IsActive)
            {
                _logger.LogWarning("Session is inactive (logged out): {Token}", sessionToken.Substring(0, Math.Min(10, sessionToken.Length)));
                return (false, "Session has been logged out");
            }

            // Check absolute timeout (expires after 8 hours regardless of activity)
            if (DateTime.UtcNow > session.ExpiresAt)
            {
                await InvalidateSessionAsync(sessionToken, "Absolute timeout reached");
                return (false, "Session expired (absolute timeout)");
            }

            // Check idle timeout (30 minutes of inactivity)
            var idleTime = DateTime.UtcNow - session.LastActivity;
            if (idleTime.TotalMinutes > _sessionTimeoutMinutes)
            {
                await InvalidateSessionAsync(sessionToken, "Idle timeout");
                return (false, "Session expired (idle timeout)");
            }

            // Update last activity time (need to re-fetch with tracking)
            var trackedSession = await _context.UserSessions.FindAsync(session.Id);
            if (trackedSession != null)
            {
                trackedSession.LastActivity = DateTime.UtcNow;
                await _context.SaveChangesAsync();
            }

            return (true, null);
        }

        /// <summary>
        /// Invalidates a session
        /// </summary>
        public async Task InvalidateSessionAsync(string sessionToken, string reason)
        {
            var session = await _context.UserSessions
                .FirstOrDefaultAsync(s => s.SessionToken == sessionToken);

            if (session != null)
            {
                session.IsActive = false;
                session.LogoutTime = DateTime.UtcNow;
                await _context.SaveChangesAsync();

                _logger.LogInformation("Session invalidated: {Token}, Reason: {Reason}", 
                    sessionToken.Substring(0, 10) + "...", reason);
            }
        }

        /// <summary>
        /// Gets all active sessions for a member
        /// </summary>
        public async Task<List<UserSession>> GetActiveSessionsAsync(int memberId)
        {
            return await _context.UserSessions
                .Where(s => s.MemberId == memberId && s.IsActive)
                .OrderByDescending(s => s.LastActivity)
                .ToListAsync();
        }

        /// <summary>
        /// Detects if user has multiple active sessions (different devices/browsers)
        /// </summary>
        public async Task<(bool HasMultipleSessions, int SessionCount, List<SessionInfo> Sessions)> 
            DetectMultipleLoginsAsync(int memberId)
        {
            var activeSessions = await GetActiveSessionsAsync(memberId);

            // Clean up expired sessions
            var now = DateTime.UtcNow;
            var validSessions = new List<UserSession>();

            foreach (var session in activeSessions)
            {
                // Check if session is still valid
                var idleTime = now - session.LastActivity;
                if (now <= session.ExpiresAt && idleTime.TotalMinutes <= _sessionTimeoutMinutes)
                {
                    validSessions.Add(session);
                }
                else
                {
                    // Clean up expired session
                    session.IsActive = false;
                    session.LogoutTime = now;
                }
            }

            await _context.SaveChangesAsync();

            var sessionInfos = validSessions.Select(s => new SessionInfo
            {
                SessionId = s.Id,
                DeviceIdentifier = s.DeviceIdentifier ?? "Unknown",
                IpAddress = s.IpAddress ?? "Unknown",
                LastActivity = s.LastActivity,
                CreatedAt = s.CreatedAt,
                UserAgent = s.UserAgent ?? "Unknown"
            }).ToList();

            return (validSessions.Count > 1, validSessions.Count, sessionInfos);
        }

        /// <summary>
        /// Logs out all sessions for a member
        /// </summary>
        public async Task LogoutAllSessionsAsync(int memberId)
        {
            var sessions = await _context.UserSessions
                .Where(s => s.MemberId == memberId && s.IsActive)
                .ToListAsync();

            foreach (var session in sessions)
            {
                session.IsActive = false;
                session.LogoutTime = DateTime.UtcNow;
            }

            await _context.SaveChangesAsync();

            _logger.LogInformation("All sessions logged out for MemberId: {MemberId}", memberId);
        }

        /// <summary>
        /// Logs out specific session
        /// </summary>
        public async Task LogoutSessionAsync(int sessionId, int memberId)
        {
            var session = await _context.UserSessions
                .FirstOrDefaultAsync(s => s.Id == sessionId && s.MemberId == memberId && s.IsActive);

            if (session != null)
            {
                session.IsActive = false;
                session.LogoutTime = DateTime.UtcNow;
                await _context.SaveChangesAsync();

                _logger.LogInformation("Session {SessionId} (Token: {Token}) logged out for MemberId: {MemberId}", 
                    sessionId, session.SessionToken.Substring(0, Math.Min(10, session.SessionToken.Length)), memberId);
                
                // Clear any EF Core tracking to ensure fresh reads
                _context.ChangeTracker.Clear();
            }
            else
            {
                _logger.LogWarning("Could not find active session {SessionId} for member {MemberId}", sessionId, memberId);
            }
        }

        /// <summary>
        /// Gets session by token
        /// </summary>
        public async Task<UserSession?> GetSessionByTokenAsync(string sessionToken)
        {
            return await _context.UserSessions
                .Include(s => s.Member)
                .FirstOrDefaultAsync(s => s.SessionToken == sessionToken && s.IsActive);
        }

        /// <summary>
        /// Cleans up old inactive sessions (database maintenance)
        /// </summary>
        public async Task CleanupOldSessionsAsync(int daysToKeep = 30)
        {
            var cutoffDate = DateTime.UtcNow.AddDays(-daysToKeep);
            
            var oldSessions = await _context.UserSessions
                .Where(s => !s.IsActive && s.LogoutTime < cutoffDate)
                .ToListAsync();

            _context.UserSessions.RemoveRange(oldSessions);
            await _context.SaveChangesAsync();

            _logger.LogInformation("Cleaned up {Count} old sessions", oldSessions.Count);
        }

        /// <summary>
        /// Generates a cryptographically secure session token
        /// </summary>
        private string GenerateSecureToken()
        {
            var randomBytes = new byte[64];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(randomBytes);
            }
            return Convert.ToBase64String(randomBytes);
        }

        /// <summary>
        /// Generates device identifier from user agent
        /// </summary>
        private string GenerateDeviceIdentifier(string userAgent)
        {
            using (var sha256 = SHA256.Create())
            {
                var hashBytes = sha256.ComputeHash(Encoding.UTF8.GetBytes(userAgent));
                return Convert.ToBase64String(hashBytes).Substring(0, 32);
            }
        }
    }

    public class SessionInfo
    {
        public int SessionId { get; set; }
        public string DeviceIdentifier { get; set; } = string.Empty;
        public string IpAddress { get; set; } = string.Empty;
        public DateTime LastActivity { get; set; }
        public DateTime CreatedAt { get; set; }
        public string UserAgent { get; set; } = string.Empty;
        
        public string DeviceType
        {
            get
            {
                if (UserAgent.Contains("Mobile", StringComparison.OrdinalIgnoreCase))
                    return "Mobile Device";
                if (UserAgent.Contains("Tablet", StringComparison.OrdinalIgnoreCase))
                    return "Tablet";
                return "Desktop Browser";
            }
        }
        
        public string Browser
        {
            get
            {
                if (UserAgent.Contains("Edge", StringComparison.OrdinalIgnoreCase))
                    return "Microsoft Edge";
                if (UserAgent.Contains("Chrome", StringComparison.OrdinalIgnoreCase))
                    return "Google Chrome";
                if (UserAgent.Contains("Firefox", StringComparison.OrdinalIgnoreCase))
                    return "Mozilla Firefox";
                if (UserAgent.Contains("Safari", StringComparison.OrdinalIgnoreCase))
                    return "Safari";
                return "Unknown Browser";
            }
        }
    }
}
