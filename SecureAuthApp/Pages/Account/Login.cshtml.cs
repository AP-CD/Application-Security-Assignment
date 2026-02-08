using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using SecureAuthApp.Data;
using SecureAuthApp.Services;
using SecureAuthApp.ViewModels;

namespace SecureAuthApp.Pages.Account
{
    public class LoginModel : PageModel
    {
        private readonly ApplicationDbContext _context;
        private readonly PasswordService _passwordService;
        private readonly SessionManagementService _sessionService;
        private readonly AuditService _auditService;
        private readonly ReCaptchaService _recaptchaService;
        private readonly TwoFactorAuthService _twoFactorService;
        private readonly IConfiguration _configuration;
        private readonly ILogger<LoginModel> _logger;
        private const int MaxLoginAttempts = 3;
        private const int LockoutDurationMinutes = 2;

        public LoginModel(
            ApplicationDbContext context,
            PasswordService passwordService,
            SessionManagementService sessionService,
            AuditService auditService,
            ReCaptchaService recaptchaService,
            TwoFactorAuthService twoFactorService,
            IConfiguration configuration,
            ILogger<LoginModel> logger)
        {
            _context = context;
            _passwordService = passwordService;
            _sessionService = sessionService;
            _auditService = auditService;
            _recaptchaService = recaptchaService;
            _twoFactorService = twoFactorService;
            _configuration = configuration;
            _logger = logger;
        }

        [BindProperty]
        public LoginViewModel Input { get; set; } = new LoginViewModel();

        [BindProperty(Name = "RecaptchaToken")]
        public string RecaptchaToken { get; set; } = string.Empty;

        public string? SuccessMessage { get; set; }
        public string? TimeoutMessage { get; set; }

        public void OnGet()
        {
            // Get success message from TempData if redirected from registration
            if (TempData["SuccessMessage"] != null)
            {
                SuccessMessage = TempData["SuccessMessage"]?.ToString();
            }

            // Get timeout message from Session if session expired
            TimeoutMessage = HttpContext.Session.GetString("TimeoutMessage");
            if (!string.IsNullOrEmpty(TimeoutMessage))
            {
                HttpContext.Session.Remove("TimeoutMessage");
            }
        }

        public async Task<IActionResult> OnPostAsync()
        {
            if (!ModelState.IsValid)
            {
                return Page();
            }

            // Verify reCAPTCHA token
            var minimumScore = _configuration.GetValue<double>("ReCaptcha:MinimumScore", 0.5);
            var (isValid, score, message) = await _recaptchaService.ValidateAsync(
                RecaptchaToken,
                "login",
                minimumScore
            );
            
            if (!isValid)
            {
                _logger.LogWarning("reCAPTCHA validation failed for login attempt: {Message}, Score: {Score}", 
                    message, score);
                ModelState.AddModelError(string.Empty, 
                    "Security verification failed. Please try again. If the problem persists, please contact support.");
                return Page();
            }

            _logger.LogInformation("reCAPTCHA validation passed with score: {Score}", score);

            // Get client information
            var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "Unknown";
            var userAgent = HttpContext.Request.Headers["User-Agent"].ToString();

            // Find user by email
            var member = await _context.Members
                .FirstOrDefaultAsync(m => m.Email == Input.Email);

            if (member == null)
            {
                // Log failed attempt for non-existent user
                await _auditService.LogLoginFailureAsync(Input.Email, "User not found", ipAddress, userAgent);
                ModelState.AddModelError(string.Empty, "Invalid email or password.");
                return Page();
            }

            // Check if account is locked
            if (member.AccountLockedUntil.HasValue && member.AccountLockedUntil.Value > DateTime.UtcNow)
            {
                var remainingMinutes = (int)(member.AccountLockedUntil.Value - DateTime.UtcNow).TotalMinutes + 1;
                ModelState.AddModelError(string.Empty, 
                    $"Account is locked due to multiple failed login attempts. Please try again in {remainingMinutes} minutes.");
                
                await _auditService.LogLoginFailureAsync(Input.Email, "Account locked", ipAddress, userAgent);
                return Page();
            }

            // Reset lockout if time has passed
            if (member.AccountLockedUntil.HasValue && member.AccountLockedUntil.Value <= DateTime.UtcNow)
            {
                member.AccountLockedUntil = null;
                member.FailedLoginAttempts = 0;
                await _context.SaveChangesAsync();
            }

            // Verify password
            if (!_passwordService.VerifyPassword(Input.Password, member.Password))
            {
                // Increment failed login attempts
                member.FailedLoginAttempts++;
                member.LastLoginAttempt = DateTime.UtcNow;

                if (member.FailedLoginAttempts >= MaxLoginAttempts)
                {
                    // Lock the account
                    member.AccountLockedUntil = DateTime.UtcNow.AddMinutes(LockoutDurationMinutes);
                    await _context.SaveChangesAsync();

                    // Log account lockout
                    await _auditService.LogAccountLockoutAsync(
                        member.Id, 
                        member.Email, 
                        member.AccountLockedUntil.Value, 
                        ipAddress, 
                        userAgent);

                    _logger.LogWarning("Account locked for email: {Email} due to {Attempts} failed attempts", 
                        Input.Email, member.FailedLoginAttempts);

                    ModelState.AddModelError(string.Empty, 
                        $"Account locked due to {MaxLoginAttempts} failed login attempts. Please try again in {LockoutDurationMinutes} minutes.");
                }
                else
                {
                    await _context.SaveChangesAsync();
                    
                    // Log failed attempt
                    await _auditService.LogLoginFailureAsync(
                        Input.Email, 
                        $"Invalid password (Attempt {member.FailedLoginAttempts}/{MaxLoginAttempts})", 
                        ipAddress, 
                        userAgent);

                    _logger.LogWarning("Failed login attempt {Count}/{Max} for email: {Email}", 
                        member.FailedLoginAttempts, MaxLoginAttempts, Input.Email);

                    var remainingAttempts = MaxLoginAttempts - member.FailedLoginAttempts;
                    ModelState.AddModelError(string.Empty, 
                        $"Invalid email or password. {remainingAttempts} attempts remaining before account lockout.");
                }

                return Page();
            }

            // Login successful - Reset failed attempts
            member.FailedLoginAttempts = 0;
            member.AccountLockedUntil = null;
            member.LastLoginAttempt = DateTime.UtcNow;
            await _context.SaveChangesAsync();

            _logger.LogInformation("User logged in successfully: {Email}", Input.Email);

            // Check if 2FA is enabled for this user
            var is2FAEnabled = await _twoFactorService.IsTwoFactorEnabledAsync(member.Id);
            
            if (is2FAEnabled)
            {
                // Store user ID in temporary session for 2FA verification
                HttpContext.Session.SetInt32("Pending2FAUserId", member.Id);
                
                _logger.LogInformation("User {Email} requires 2FA verification", Input.Email);
                
                // Redirect to 2FA verification page
                return RedirectToPage("/Account/Verify2FA");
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

            // Log successful login
            await _auditService.LogLoginSuccessAsync(
                member.Id, 
                member.Email, 
                ipAddress, 
                userAgent, 
                session.SessionToken);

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

            // Check for multiple active sessions
            var (hasMultiple, sessionCount, sessions) = await _sessionService.DetectMultipleLoginsAsync(member.Id);
            
            if (hasMultiple)
            {
                TempData["MultipleSessionWarning"] = $"Warning: You have {sessionCount} active sessions from different devices/browsers.";
                
                // Log multiple session detection
                await _auditService.LogMultipleSessionDetectionAsync(
                    member.Id, 
                    sessionCount, 
                    ipAddress, 
                    userAgent);

                _logger.LogWarning("Multiple active sessions detected for user: {Email}, Count: {Count}", 
                    Input.Email, sessionCount);
            }

            TempData["LoginSuccess"] = "Login successful! Welcome back!";
            return RedirectToPage("/Account/Dashboard");
        }
    }
}
