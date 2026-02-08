using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SecureAuthApp.Services;

namespace SecureAuthApp.Pages.Account
{
    public class SessionsModel : PageModel
    {
        private readonly SessionManagementService _sessionService;
        private readonly ILogger<SessionsModel> _logger;

        public SessionsModel(SessionManagementService sessionService, ILogger<SessionsModel> logger)
        {
            _sessionService = sessionService;
            _logger = logger;
        }

        public List<SessionInfo> ActiveSessions { get; set; } = new List<SessionInfo>();
        public string CurrentSessionToken { get; set; } = string.Empty;

        public async Task<IActionResult> OnGetAsync()
        {
            var userId = HttpContext.Session.GetInt32("UserId");
            if (userId == null)
            {
                return RedirectToPage("/Account/Login");
            }

            CurrentSessionToken = HttpContext.Session.GetString("SessionToken") ?? "";

            var (hasMultiple, count, sessions) = await _sessionService.DetectMultipleLoginsAsync(userId.Value);
            ActiveSessions = sessions;

            return Page();
        }

        public async Task<IActionResult> OnPostLogoutSessionAsync(int sessionId)
        {
            var userId = HttpContext.Session.GetInt32("UserId");
            if (userId == null)
            {
                return RedirectToPage("/Account/Login");
            }

            await _sessionService.LogoutSessionAsync(sessionId, userId.Value);
            
            TempData["SessionMessage"] = "Session has been logged out successfully.";
            return RedirectToPage();
        }

        public async Task<IActionResult> OnPostLogoutAllAsync()
        {
            var userId = HttpContext.Session.GetInt32("UserId");
            if (userId == null)
            {
                return RedirectToPage("/Account/Login");
            }

            await _sessionService.LogoutAllSessionsAsync(userId.Value);
            HttpContext.Session.Clear();
            
            TempData["LogoutSuccess"] = "All sessions have been logged out.";
            return RedirectToPage("/Account/Login");
        }
    }
}
