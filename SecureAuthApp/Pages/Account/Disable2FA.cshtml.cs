using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using SecureAuthApp.Data;
using SecureAuthApp.Services;
using SecureAuthApp.ViewModels;

namespace SecureAuthApp.Pages.Account
{
    public class Disable2FAModel : PageModel
    {
        private readonly ApplicationDbContext _context;
        private readonly TwoFactorAuthService _twoFactorService;
        private readonly PasswordService _passwordService;
        private readonly ILogger<Disable2FAModel> _logger;

        public Disable2FAModel(
            ApplicationDbContext context,
            TwoFactorAuthService twoFactorService,
            PasswordService passwordService,
            ILogger<Disable2FAModel> logger)
        {
            _context = context;
            _twoFactorService = twoFactorService;
            _passwordService = passwordService;
            _logger = logger;
        }

        [BindProperty]
        public Disable2FAViewModel Input { get; set; } = new Disable2FAViewModel();

        public string? ErrorMessage { get; set; }
        public bool Is2FAEnabled { get; set; }

        public async Task<IActionResult> OnGetAsync()
        {
            var userId = HttpContext.Session.GetInt32("UserId");
            if (!userId.HasValue)
            {
                return RedirectToPage("/Account/Login");
            }

            try
            {
                Is2FAEnabled = await _twoFactorService.IsTwoFactorEnabledAsync(userId.Value);
                
                if (!Is2FAEnabled)
                {
                    TempData["InfoMessage"] = "Two-Factor Authentication is not enabled for your account.";
                    return RedirectToPage("/Account/Dashboard");
                }

                return Page();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error checking 2FA status for user {UserId}", userId.Value);
                ErrorMessage = "An error occurred while loading the page.";
                return Page();
            }
        }

        public async Task<IActionResult> OnPostAsync()
        {
            var userId = HttpContext.Session.GetInt32("UserId");
            if (!userId.HasValue)
            {
                return RedirectToPage("/Account/Login");
            }

            if (!ModelState.IsValid)
            {
                ErrorMessage = "Please correct the errors and try again.";
                Is2FAEnabled = true;
                return Page();
            }

            if (!Input.ConfirmDisable)
            {
                ErrorMessage = "Please confirm that you want to disable Two-Factor Authentication.";
                Is2FAEnabled = true;
                return Page();
            }

            try
            {
                // Get member for password verification
                var member = await _context.Members
                    .FirstOrDefaultAsync(m => m.Id == userId.Value);
                
                if (member == null)
                {
                    ErrorMessage = "User not found.";
                    return Page();
                }

                // Verify password
                if (!_passwordService.VerifyPassword(Input.Password, member.Password))
                {
                    ErrorMessage = "Incorrect password. Please try again.";
                    Is2FAEnabled = true;
                    return Page();
                }

                var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "Unknown";
                var userAgent = HttpContext.Request.Headers["User-Agent"].ToString();

                var result = await _twoFactorService.DisableTwoFactorAsync(
                    userId.Value,
                    Input.Password,
                    ipAddress,
                    userAgent
                );

                if (result.Success)
                {
                    TempData["SuccessMessage"] = "Two-Factor Authentication has been disabled for your account. " +
                        "You can enable it again at any time from your Dashboard.";
                    return RedirectToPage("/Account/Dashboard");
                }
                else
                {
                    ErrorMessage = result.Message;
                    Is2FAEnabled = true;
                    return Page();
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error disabling 2FA for user {UserId}", userId.Value);
                ErrorMessage = "An error occurred while disabling Two-Factor Authentication.";
                Is2FAEnabled = true;
                return Page();
            }
        }
    }
}
