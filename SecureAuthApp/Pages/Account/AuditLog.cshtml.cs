using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SecureAuthApp.Models;
using SecureAuthApp.Services;

namespace SecureAuthApp.Pages.Account
{
    public class AuditLogModel : PageModel
    {
        private readonly AuditService _auditService;
        private readonly ILogger<AuditLogModel> _logger;

        public AuditLogModel(AuditService auditService, ILogger<AuditLogModel> logger)
        {
            _auditService = auditService;
            _logger = logger;
        }

        public List<AuditLog> AuditLogs { get; set; } = new List<AuditLog>();

        public async Task<IActionResult> OnGetAsync()
        {
            // Check if user is logged in
            var userId = HttpContext.Session.GetInt32("UserId");
            if (!userId.HasValue)
            {
                return RedirectToPage("/Account/Login");
            }

            try
            {
                // Get user's audit logs
                AuditLogs = await _auditService.GetUserAuditLogsAsync(userId.Value, 50);
                
                _logger.LogInformation("Audit log page accessed by user: {UserId}", userId.Value);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error loading audit logs for user: {UserId}", userId.Value);
                TempData["ErrorMessage"] = "Error loading activity logs. Please try again.";
            }

            return Page();
        }
    }
}
