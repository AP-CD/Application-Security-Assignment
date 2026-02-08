using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SecureAuthApp.Services;

namespace SecureAuthApp.Pages.Account
{
    public class LogoutModel : PageModel
    {
        private readonly SessionManagementService _sessionService;
        private readonly AuditService _auditService;
        private readonly ILogger<LogoutModel> _logger;

        public LogoutModel(
            SessionManagementService sessionService, 
            AuditService auditService,
            ILogger<LogoutModel> logger)
        {
            _sessionService = sessionService;
            _auditService = auditService;
            _logger = logger;
        }

        public async Task<IActionResult> OnGetAsync()
        {
            return await PerformLogoutAsync();
        }

        public async Task<IActionResult> OnPostAsync()
        {
            return await PerformLogoutAsync();
        }

        private async Task<IActionResult> PerformLogoutAsync()
        {
            // Add no-cache headers to prevent browser caching
            Response.Headers["Cache-Control"] = "no-cache, no-store, must-revalidate";
            Response.Headers["Pragma"] = "no-cache";
            Response.Headers["Expires"] = "0";

            var sessionToken = HttpContext.Session.GetString("SessionToken");
            var userEmail = HttpContext.Session.GetString("UserEmail");
            var userId = HttpContext.Session.GetInt32("UserId");

            if (!string.IsNullOrEmpty(sessionToken))
            {
                // Get client information
                var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "Unknown";
                var userAgent = HttpContext.Request.Headers["User-Agent"].ToString();

                // Log logout activity
                if (userId.HasValue)
                {
                    await _auditService.LogLogoutAsync(
                        userId.Value, 
                        userEmail ?? "Unknown", 
                        ipAddress, 
                        userAgent, 
                        sessionToken);
                }

                // Invalidate session in database
                await _sessionService.InvalidateSessionAsync(sessionToken, "User logout");
                _logger.LogInformation("User logged out: {Email}", userEmail);
            }

            // Clear all session data
            HttpContext.Session.Clear();
            
            // Remove AuthCookie to prevent session fixation
            Response.Cookies.Delete("AuthCookie");
            // Also expire it explicitly
            Response.Cookies.Append("AuthCookie", "", new CookieOptions
            {
                HttpOnly = true,
                Secure = true,
                Expires = DateTimeOffset.UtcNow.AddMonths(-3)
            });
            
            // Commit session changes immediately
            await HttpContext.Session.CommitAsync();

            TempData["LogoutSuccess"] = "You have been successfully logged out.";
            return RedirectToPage("/Index");
        }
    }
}
