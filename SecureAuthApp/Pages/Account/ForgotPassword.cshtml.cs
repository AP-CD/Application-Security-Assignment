using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SecureAuthApp.Services;
using SecureAuthApp.ViewModels;

namespace SecureAuthApp.Pages.Account
{
    public class ForgotPasswordModel : PageModel
    {
        private readonly PasswordResetService _passwordResetService;
        private readonly InputValidationService _validationService;
        private readonly IConfiguration _configuration;
        private readonly ILogger<ForgotPasswordModel> _logger;

        public ForgotPasswordModel(
            PasswordResetService passwordResetService,
            InputValidationService validationService,
            IConfiguration configuration,
            ILogger<ForgotPasswordModel> logger)
        {
            _passwordResetService = passwordResetService;
            _validationService = validationService;
            _configuration = configuration;
            _logger = logger;
        }

        [BindProperty]
        public ForgotPasswordViewModel Input { get; set; } = new ForgotPasswordViewModel();

        public string? SuccessMessage { get; set; }

        public void OnGet()
        {
        }

        public async Task<IActionResult> OnPostAsync()
        {
            if (!ModelState.IsValid)
            {
                return Page();
            }

            // Validate email format
            if (!_validationService.IsValidEmail(Input.Email))
            {
                ModelState.AddModelError("Input.Email", "Invalid email format.");
                return Page();
            }

            // Get IP address
            var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "Unknown";

            // Get base URL
            var baseUrl = $"{Request.Scheme}://{Request.Host}";

            // Request password reset
            var result = await _passwordResetService.RequestPasswordResetAsync(
                Input.Email,
                ipAddress,
                baseUrl
            );

            // Always show success message to prevent email enumeration
            SuccessMessage = result.Message;
            ModelState.Clear();
            Input = new ForgotPasswordViewModel();

            _logger.LogInformation("Password reset requested for email: {Email} from IP: {IpAddress}", 
                Input.Email, ipAddress);

            return Page();
        }
    }
}
