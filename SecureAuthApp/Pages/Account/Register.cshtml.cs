using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using SecureAuthApp.Data;
using SecureAuthApp.Models;
using SecureAuthApp.Services;
using SecureAuthApp.ViewModels;

namespace SecureAuthApp.Pages.Account
{
    public class RegisterModel : PageModel
    {
        private readonly ApplicationDbContext _context;
        private readonly EncryptionService _encryptionService;
        private readonly PasswordService _passwordService;
        private readonly PasswordStrengthService _passwordStrengthService;
        private readonly AuditService _auditService;
        private readonly ReCaptchaService _recaptchaService;
        private readonly InputValidationService _validationService;
        private readonly IConfiguration _configuration;
        private readonly IWebHostEnvironment _environment;
        private readonly ILogger<RegisterModel> _logger;

        public RegisterModel(
            ApplicationDbContext context,
            EncryptionService encryptionService,
            PasswordService passwordService,
            PasswordStrengthService passwordStrengthService,
            AuditService auditService,
            ReCaptchaService recaptchaService,
            InputValidationService validationService,
            IConfiguration configuration,
            IWebHostEnvironment environment,
            ILogger<RegisterModel> logger)
        {
            _context = context;
            _encryptionService = encryptionService;
            _passwordService = passwordService;
            _passwordStrengthService = passwordStrengthService;
            _auditService = auditService;
            _recaptchaService = recaptchaService;
            _validationService = validationService;
            _configuration = configuration;
            _environment = environment;
            _logger = logger;
        }

        [BindProperty]
        public RegisterViewModel Input { get; set; } = new RegisterViewModel();

        [BindProperty(Name = "RecaptchaToken")]
        public string RecaptchaToken { get; set; } = string.Empty;

        public string? ErrorMessage { get; set; }

        public void OnGet()
        {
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
                "register",
                minimumScore
            );
            
            if (!isValid)
            {
                _logger.LogWarning("reCAPTCHA validation failed for registration attempt: {Message}, Score: {Score}", 
                    message, score);
                ModelState.AddModelError(string.Empty, 
                    "Security verification failed. Please try again. If the problem persists, please contact support.");
                return Page();
            }

            _logger.LogInformation("reCAPTCHA validation passed with score: {Score}", score);

            // ===== COMPREHENSIVE INPUT VALIDATION =====
            
            // Validate First Name
            var firstNameValidation = _validationService.ValidateInput(Input.FirstName, new ValidationOptions
            {
                FieldName = "First Name",
                MinLength = 1,
                MaxLength = 50,
                CheckXss = true,
                CheckSqlInjection = true
            });
            
            if (!firstNameValidation.IsValid)
            {
                ModelState.AddModelError("Input.FirstName", firstNameValidation.ErrorMessage!);
                return Page();
            }

            // Validate Last Name
            var lastNameValidation = _validationService.ValidateInput(Input.LastName, new ValidationOptions
            {
                FieldName = "Last Name",
                MinLength = 1,
                MaxLength = 50,
                CheckXss = true,
                CheckSqlInjection = true
            });
            
            if (!lastNameValidation.IsValid)
            {
                ModelState.AddModelError("Input.LastName", lastNameValidation.ErrorMessage!);
                return Page();
            }

            // Validate NRIC
            if (!_validationService.IsValidNric(Input.NRIC))
            {
                ModelState.AddModelError("Input.NRIC", "Invalid NRIC format. Please enter a valid Singapore NRIC (e.g., S1234567A).");
                return Page();
            }

            // Validate Email
            if (!_validationService.IsValidEmail(Input.Email))
            {
                ModelState.AddModelError("Input.Email", "Invalid email format.");
                return Page();
            }

            // Validate Date of Birth
            if (!_validationService.IsValidDateOfBirth(Input.DateOfBirth))
            {
                ModelState.AddModelError("Input.DateOfBirth", "Invalid date of birth. You must be at least 13 years old and no more than 150 years old.");
                return Page();
            }

            // Validate Who Am I (if provided)
            if (!string.IsNullOrWhiteSpace(Input.WhoAmI))
            {
                var whoAmIValidation = _validationService.ValidateInput(Input.WhoAmI, new ValidationOptions
                {
                    FieldName = "Who Am I",
                    Required = false,
                    MinLength = 0,
                    MaxLength = 1000,
                    CheckXss = true,
                    CheckSqlInjection = true,
                    SanitizeHtml = true
                });
                
                if (!whoAmIValidation.IsValid)
                {
                    ModelState.AddModelError("Input.WhoAmI", whoAmIValidation.ErrorMessage!);
                    return Page();
                }
                
                // Use sanitized value
                Input.WhoAmI = whoAmIValidation.SanitizedValue;
            }

            // Server-side password strength validation
            var passwordStrength = _passwordStrengthService.CheckPasswordStrength(Input.Password);
            if (passwordStrength.Score < 70) // Require at least "Strong" password
            {
                ModelState.AddModelError("Input.Password", $"Password strength is '{passwordStrength.Strength}'. Please create a stronger password. Issues: {string.Join(", ", passwordStrength.Feedback.Where(f => f.StartsWith("❌") || f.StartsWith("⚠")))}");
                return Page();
            }

            // Check if email already exists
            var existingMember = await _context.Members
                .FirstOrDefaultAsync(m => m.Email == Input.Email);

            if (existingMember != null)
            {
                ModelState.AddModelError(string.Empty, "An account with this email already exists. Please use a different email or login.");
                return Page();
            }

            // Validate resume file if uploaded
            string? resumePath = null;
            if (Input.Resume != null)
            {
                var allowedExtensions = new[] { ".pdf", ".docx", ".jpg", ".jpeg", ".png" };
                var fileExtension = Path.GetExtension(Input.Resume.FileName).ToLowerInvariant();

                if (!allowedExtensions.Contains(fileExtension))
                {
                    ModelState.AddModelError("Input.Resume", "Only .pdf, .docx, .jpg, .jpeg, and .png files are allowed for resume.");
                    return Page();
                }

                try
                {
                    // Save the resume file to a location outside OneDrive
                    var uploadsFolder = Path.Combine(Path.GetTempPath(), "SecureAuthApp", "resumes");
                    
                    // Ensure directory exists
                    if (!Directory.Exists(uploadsFolder))
                    {
                        Directory.CreateDirectory(uploadsFolder);
                    }

                    var uniqueFileName = $"{Guid.NewGuid()}{fileExtension}";
                    var filePath = Path.Combine(uploadsFolder, uniqueFileName);

                    using (var fileStream = new FileStream(filePath, FileMode.Create, FileAccess.Write, FileShare.None))
                    {
                        await Input.Resume.CopyToAsync(fileStream);
                    }

                    // Store the actual file path (not web path since it's outside wwwroot)
                    resumePath = filePath;
                }
                catch (UnauthorizedAccessException ex)
                {
                    _logger.LogError(ex, "Access denied when trying to save resume file");
                    ModelState.AddModelError("Input.Resume", "Unable to save resume file. Please ensure the uploads folder has proper permissions.");
                    return Page();
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Error saving resume file");
                    ModelState.AddModelError("Input.Resume", "An error occurred while uploading your resume. Please try again.");
                    return Page();
                }
            }

            // Check for duplicate NRIC
            var existingMembers = await _context.Members.ToListAsync();
            foreach (var memberToCheck in existingMembers)
            {
                try
                {
                    var decryptedNRIC = _encryptionService.Decrypt(memberToCheck.EncryptedNRIC);
                    if (decryptedNRIC.Equals(Input.NRIC, StringComparison.OrdinalIgnoreCase))
                    {
                        ModelState.AddModelError("Input.NRIC", "This NRIC is already registered in the system.");
                        return Page();
                    }
                }
                catch
                {
                    // Skip if decryption fails
                    continue;
                }
            }

            // Create new member with encrypted sensitive data
            var member = new Member
            {
                EncryptedFirstName = _encryptionService.Encrypt(Input.FirstName),
                EncryptedLastName = _encryptionService.Encrypt(Input.LastName),
                EncryptedGender = _encryptionService.Encrypt(Input.Gender),
                EncryptedNRIC = _encryptionService.Encrypt(Input.NRIC),
                Email = Input.Email,
                Password = _passwordService.HashPassword(Input.Password),
                EncryptedDateOfBirth = _encryptionService.Encrypt(Input.DateOfBirth.ToString("yyyy-MM-dd")),
                ResumePath = resumePath,
                EncryptedWhoAmI = !string.IsNullOrEmpty(Input.WhoAmI) ? _encryptionService.Encrypt(Input.WhoAmI) : null,
                RegistrationDate = DateTime.Now
            };

            try
            {
                _context.Members.Add(member);
                await _context.SaveChangesAsync();

                _logger.LogInformation("New member registered: {Email}", Input.Email);

                // Log registration activity
                var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "Unknown";
                var userAgent = HttpContext.Request.Headers["User-Agent"].ToString();
                await _auditService.LogRegistrationAsync(member.Id, member.Email, ipAddress, userAgent);

                TempData["SuccessMessage"] = "Registration successful! Please login to continue.";
                return RedirectToPage("/Account/Login");
            }
            catch (DbUpdateException ex)
            {
                _logger.LogError(ex, "Error saving member to database");

                // Check if it's a unique constraint violation
                if (ex.InnerException?.Message.Contains("UNIQUE") == true)
                {
                    ModelState.AddModelError(string.Empty, "An account with this email already exists.");
                }
                else
                {
                    ModelState.AddModelError(string.Empty, "An error occurred while creating your account. Please try again.");
                }

                return Page();
            }
        }
    }
}
