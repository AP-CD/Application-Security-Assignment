using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SecureAuthApp.Services;
using SecureAuthApp.ViewModels;

namespace SecureAuthApp.Pages.Account
{
    public class ChangePasswordModel : PageModel
    {
        private readonly PasswordHistoryService _passwordHistoryService;
        private readonly PasswordStrengthService _passwordStrengthService;
        private readonly ILogger<ChangePasswordModel> _logger;

        public ChangePasswordModel(
            PasswordHistoryService passwordHistoryService,
            PasswordStrengthService passwordStrengthService,
            ILogger<ChangePasswordModel> logger)
        {
            _passwordHistoryService = passwordHistoryService;
            _passwordStrengthService = passwordStrengthService;
            _logger = logger;
        }

        [BindProperty]
        public ChangePasswordViewModel Input { get; set; } = new ChangePasswordViewModel();

        public string? SuccessMessage { get; set; }
        public int DaysUntilExpiration { get; set; }
        public bool PasswordExpiringSoon { get; set; }

        public async Task<IActionResult> OnGetAsync()
        {
            var userId = HttpContext.Session.GetInt32("UserId");
            if (!userId.HasValue)
            {
                return RedirectToPage("/Account/Login");
            }

            // Check password expiration status
            var member = await _passwordHistoryService.GetMemberAsync(userId.Value);
            if (member != null)
            {
                DaysUntilExpiration = _passwordHistoryService.GetDaysUntilPasswordExpires(member);
                PasswordExpiringSoon = DaysUntilExpiration <= 7;
            }

            // Check for success message
            if (TempData["SuccessMessage"] != null)
            {
                SuccessMessage = TempData["SuccessMessage"]?.ToString();
            }

            return Page();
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
                return Page();
            }

            // Validate password strength
            var strengthResult = _passwordStrengthService.CheckPasswordStrength(Input.NewPassword);
            if (strengthResult.Score < 70)
            {
                ModelState.AddModelError("Input.NewPassword", 
                    $"Password is too weak ({strengthResult.Strength}). Please choose a stronger password.");
                return Page();
            }

            // Get IP and User-Agent
            var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString();
            var userAgent = HttpContext.Request.Headers["User-Agent"].ToString();

            // Change password
            var result = await _passwordHistoryService.ChangePasswordAsync(
                userId.Value,
                Input.CurrentPassword,
                Input.NewPassword,
                ipAddress,
                userAgent
            );

            if (!result.Success)
            {
                ModelState.AddModelError(string.Empty, result.ErrorMessage);
                return Page();
            }

            _logger.LogInformation("Password changed successfully for user: {UserId}", userId.Value);

            TempData["SuccessMessage"] = result.ErrorMessage;
            return RedirectToPage("/Account/Dashboard");
        }
    }
}
