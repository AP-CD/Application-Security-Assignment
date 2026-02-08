using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SecureAuthApp.Services;
using SecureAuthApp.ViewModels;

namespace SecureAuthApp.Pages.Account
{
    public class ResetPasswordModel : PageModel
    {
        private readonly PasswordResetService _passwordResetService;
        private readonly PasswordStrengthService _passwordStrengthService;
        private readonly ILogger<ResetPasswordModel> _logger;

        public ResetPasswordModel(
            PasswordResetService passwordResetService,
            PasswordStrengthService passwordStrengthService,
            ILogger<ResetPasswordModel> logger)
        {
            _passwordResetService = passwordResetService;
            _passwordStrengthService = passwordStrengthService;
            _logger = logger;
        }

        [BindProperty]
        public ResetPasswordViewModel Input { get; set; } = new ResetPasswordViewModel();

        public string? ErrorMessage { get; set; }
        public bool TokenValid { get; set; } = true;

        public async Task<IActionResult> OnGetAsync(string? token)
        {
            if (string.IsNullOrEmpty(token))
            {
                ErrorMessage = "Invalid password reset link.";
                TokenValid = false;
                return Page();
            }

            // Validate token
            var validation = await _passwordResetService.ValidateResetTokenAsync(token);
            if (!validation.IsValid)
            {
                ErrorMessage = validation.Message;
                TokenValid = false;
                return Page();
            }

            Input.Token = token;
            return Page();
        }

        public async Task<IActionResult> OnPostAsync()
        {
            if (!ModelState.IsValid)
            {
                TokenValid = true;
                return Page();
            }

            // Validate password strength
            var strengthResult = _passwordStrengthService.CheckPasswordStrength(Input.NewPassword);
            if (strengthResult.Score < 70)
            {
                ModelState.AddModelError("Input.NewPassword", 
                    $"Password is too weak ({strengthResult.Strength}). Please choose a stronger password.");
                TokenValid = true;
                return Page();
            }

            // Get IP and User-Agent
            var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "Unknown";
            var userAgent = HttpContext.Request.Headers["User-Agent"].ToString();

            // Reset password
            var result = await _passwordResetService.ResetPasswordAsync(
                Input.Token,
                Input.NewPassword,
                ipAddress,
                userAgent
            );

            if (!result.Success)
            {
                ErrorMessage = result.Message;
                TokenValid = false;
                return Page();
            }

            _logger.LogInformation("Password reset successfully using token from IP: {IpAddress}", ipAddress);

            TempData["SuccessMessage"] = result.Message;
            return RedirectToPage("/Account/Login");
        }
    }
}
