using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using SecureAuthApp.Data;
using SecureAuthApp.Services;
using SecureAuthApp.ViewModels;

namespace SecureAuthApp.Pages.Account
{
    public class Verify2FAModel : PageModel
    {
        private readonly TwoFactorAuthService _twoFactorService;
        private readonly AuditService _auditService;
        private readonly SessionManagementService _sessionService;
        private readonly ApplicationDbContext _context;
        private readonly ILogger<Verify2FAModel> _logger;

        public Verify2FAModel(
            TwoFactorAuthService twoFactorService,
            AuditService auditService,
            SessionManagementService sessionService,
            ApplicationDbContext context,
            ILogger<Verify2FAModel> logger)
        {
            _twoFactorService = twoFactorService;
            _auditService = auditService;
            _sessionService = sessionService;
            _context = context;
            _logger = logger;
        }

        [BindProperty]
        public Verify2FAViewModel Input { get; set; } = new Verify2FAViewModel();

        public string? ErrorMessage { get; set; }
        public int? RemainingAttempts { get; set; }
        public bool IsLocked { get; set; }

        public IActionResult OnGet(string? returnUrl = null)
        {
            var userId = HttpContext.Session.GetInt32("Pending2FAUserId");
            if (!userId.HasValue)
            {
                return RedirectToPage("/Account/Login");
            }

            Input.ReturnUrl = returnUrl ?? "/Account/Dashboard";
            return Page();
        }

        public async Task<IActionResult> OnPostAsync()
        {
            var userId = HttpContext.Session.GetInt32("Pending2FAUserId");
            if (!userId.HasValue)
            {
                return RedirectToPage("/Account/Login");
            }

            if (!ModelState.IsValid)
            {
                ErrorMessage = "Please enter a valid verification code.";
                return Page();
            }

            try
            {
                var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "Unknown";
                var userAgent = HttpContext.Request.Headers["User-Agent"].ToString();

                var result = await _twoFactorService.VerifyTwoFactorCodeAsync(
                    userId.Value,
                    Input.Code,
                    ipAddress,
                    userAgent
                );

                if (result.Success)
                {
                    // 2FA verification successful - complete login
                    HttpContext.Session.Remove("Pending2FAUserId");
                    
                    // Get member details
                    var member = await _context.Members.FindAsync(userId.Value);
                    if (member == null)
                    {
                        ErrorMessage = "User not found. Please login again.";
                        return RedirectToPage("/Account/Login");
                    }

                    // Create secure session
                    var session = await _sessionService.CreateSessionAsync(member.Id, ipAddress, userAgent);

                    // Log session creation
                    await _auditService.LogSessionCreatedAsync(
                        member.Id, 
                        session.SessionToken, 
                        session.DeviceIdentifier ?? "Unknown", 
                        ipAddress, 
                        userAgent);

                    // Generate anti-session-fixation token
                    var authToken = Guid.NewGuid().ToString();
                    
                    // Store session information
                    HttpContext.Session.SetString("SessionToken", session.SessionToken);
                    HttpContext.Session.SetString("UserEmail", member.Email);
                    HttpContext.Session.SetInt32("UserId", member.Id);
                    HttpContext.Session.SetString("AuthToken", authToken);
                    
                    // Create AuthCookie to prevent session fixation
                    Response.Cookies.Append("AuthCookie", authToken, new CookieOptions
                    {
                        HttpOnly = true,
                        Secure = true,
                        SameSite = SameSiteMode.Strict,
                        Expires = DateTimeOffset.UtcNow.AddHours(8)
                    });

                    // Log successful 2FA verification in audit log
                    await _auditService.LogActivityAsync(
                        userId.Value,
                        AuditActivityType.TwoFactorVerified,
                        ipAddress,
                        userAgent,
                        "Two-factor authentication verified successfully"
                    );

                    // Log successful login
                    await _auditService.LogLoginSuccessAsync(
                        member.Id, 
                        member.Email, 
                        ipAddress, 
                        userAgent, 
                        session.SessionToken);

                    TempData["SuccessMessage"] = "Two-Factor Authentication verified successfully!";

                    // Redirect to return URL or dashboard
                    var returnUrl = Input.ReturnUrl ?? "/Account/Dashboard";
                    return LocalRedirect(returnUrl);
                }
                else
                {
                    // 2FA verification failed
                    ErrorMessage = result.Message;

                    // Check if account is locked
                    if (result.Message.Contains("locked"))
                    {
                        IsLocked = true;
                    }
                    else
                    {
                        // Log failed 2FA attempt
                        await _auditService.LogActivityAsync(
                            userId.Value,
                            AuditActivityType.TwoFactorFailed,
                            ipAddress,
                            userAgent,
                            $"Failed 2FA verification attempt"
                        );
                    }

                    return Page();
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error verifying 2FA code for user {UserId}", userId.Value);
                ErrorMessage = "An error occurred while verifying your code. Please try again.";
                return Page();
            }
        }

        public IActionResult OnPostCancel()
        {
            // Clear pending 2FA session
            HttpContext.Session.Remove("Pending2FAUserId");
            
            TempData["InfoMessage"] = "Two-Factor Authentication verification cancelled. Please login again.";
            return RedirectToPage("/Account/Login");
        }
    }
}
