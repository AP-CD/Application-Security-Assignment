using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SecureAuthApp.Services;
using SecureAuthApp.ViewModels;

namespace SecureAuthApp.Pages.Account
{
    public class Setup2FAModel : PageModel
    {
        private readonly TwoFactorAuthService _twoFactorService;
        private readonly ILogger<Setup2FAModel> _logger;

        public Setup2FAModel(TwoFactorAuthService twoFactorService, ILogger<Setup2FAModel> logger)
        {
            _twoFactorService = twoFactorService;
            _logger = logger;
        }

        [BindProperty]
        public Setup2FAViewModel Input { get; set; } = new Setup2FAViewModel();

        public bool ShowVerificationForm { get; set; }
        public string? ErrorMessage { get; set; }
        public string? SuccessMessage { get; set; }

        public async Task<IActionResult> OnGetAsync()
        {
            var userId = HttpContext.Session.GetInt32("UserId");
            if (!userId.HasValue)
            {
                return RedirectToPage("/Account/Login");
            }

            try
            {
                // Check if 2FA is already enabled
                var isEnabled = await _twoFactorService.IsTwoFactorEnabledAsync(userId.Value);
                if (isEnabled)
                {
                    TempData["InfoMessage"] = "Two-Factor Authentication is already enabled for your account.";
                    return RedirectToPage("/Account/Dashboard");
                }

                // Generate new 2FA setup
                var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "Unknown";
                var userAgent = HttpContext.Request.Headers["User-Agent"].ToString();

                var result = await _twoFactorService.SetupTwoFactorAsync(userId.Value, ipAddress, userAgent);

                if (result.Success)
                {
                    Input.SecretKey = result.SecretKey!;
                    Input.QrCodeUrl = result.QrCodeUrl!;
                    Input.BackupCodes = result.BackupCodes!;
                    ShowVerificationForm = true;
                }
                else
                {
                    ErrorMessage = result.Message;
                }

                return Page();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error setting up 2FA for user {UserId}", userId.Value);
                ErrorMessage = "An error occurred while setting up Two-Factor Authentication.";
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
                ErrorMessage = "Please enter a valid 6-digit verification code.";
                ShowVerificationForm = true;
                return Page();
            }

            try
            {
                var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "Unknown";
                var userAgent = HttpContext.Request.Headers["User-Agent"].ToString();

                var result = await _twoFactorService.VerifyAndEnableTwoFactorAsync(
                    userId.Value,
                    Input.VerificationCode,
                    ipAddress,
                    userAgent
                );

                if (result.Success)
                {
                    TempData["SuccessMessage"] = "Two-Factor Authentication has been enabled successfully! " +
                        "Please save your backup codes in a secure location.";
                    return RedirectToPage("/Account/Dashboard");
                }
                else
                {
                    ErrorMessage = result.Message;
                    ShowVerificationForm = true;
                    
                    // Regenerate QR code and backup codes for display
                    var setupResult = await _twoFactorService.SetupTwoFactorAsync(userId.Value, ipAddress, userAgent);
                    if (setupResult.Success)
                    {
                        Input.SecretKey = setupResult.SecretKey!;
                        Input.QrCodeUrl = setupResult.QrCodeUrl!;
                        Input.BackupCodes = setupResult.BackupCodes!;
                    }
                    
                    return Page();
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error verifying 2FA code for user {UserId}", userId.Value);
                ErrorMessage = "An error occurred while verifying your code. Please try again.";
                ShowVerificationForm = true;
                return Page();
            }
        }
    }
}
