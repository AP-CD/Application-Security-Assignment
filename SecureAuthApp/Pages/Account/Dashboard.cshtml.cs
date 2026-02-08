using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using SecureAuthApp.Data;
using SecureAuthApp.Models;
using SecureAuthApp.Services;

namespace SecureAuthApp.Pages.Account
{
    public class DashboardModel : PageModel
    {
        private readonly ApplicationDbContext _context;
        private readonly EncryptionService _encryptionService;
        private readonly AuditService _auditService;
        private readonly TwoFactorAuthService _twoFactorService;
        private readonly ILogger<DashboardModel> _logger;

        public DashboardModel(
            ApplicationDbContext context,
            EncryptionService encryptionService,
            AuditService auditService,
            TwoFactorAuthService twoFactorService,
            ILogger<DashboardModel> logger)
        {
            _context = context;
            _encryptionService = encryptionService;
            _auditService = auditService;
            _twoFactorService = twoFactorService;
            _logger = logger;
        }

        public string FirstName { get; set; } = string.Empty;
        public string LastName { get; set; } = string.Empty;
        public string Gender { get; set; } = string.Empty;
        public string NRIC { get; set; } = string.Empty;
        public string Email { get; set; } = string.Empty;
        public string DateOfBirth { get; set; } = string.Empty;
        public string? ResumePath { get; set; }
        public string? WhoAmI { get; set; }
        public DateTime RegistrationDate { get; set; }
        public bool Is2FAEnabled { get; set; }
        public int? RemainingBackupCodes { get; set; }

        public async Task<IActionResult> OnGetAsync()
        {
            // Add no-cache headers to prevent showing cached page after logout
            Response.Headers["Cache-Control"] = "no-cache, no-store, must-revalidate";
            Response.Headers["Pragma"] = "no-cache";
            Response.Headers["Expires"] = "0";

            // Check if user is logged in
            var userEmail = HttpContext.Session.GetString("UserEmail");
            if (string.IsNullOrEmpty(userEmail))
            {
                return RedirectToPage("/Account/Login");
            }

            // Get member data from database
            var member = await _context.Members
                .FirstOrDefaultAsync(m => m.Email == userEmail);

            if (member == null)
            {
                _logger.LogWarning("Member not found for email: {Email}", userEmail);
                HttpContext.Session.Clear();
                return RedirectToPage("/Account/Login");
            }

            try
            {
                // Decrypt sensitive data for display
                FirstName = _encryptionService.Decrypt(member.EncryptedFirstName);
                LastName = _encryptionService.Decrypt(member.EncryptedLastName);
                Gender = _encryptionService.Decrypt(member.EncryptedGender);
                NRIC = _encryptionService.Decrypt(member.EncryptedNRIC);
                DateOfBirth = _encryptionService.Decrypt(member.EncryptedDateOfBirth);
                
                Email = member.Email;
                ResumePath = member.ResumePath;
                WhoAmI = !string.IsNullOrEmpty(member.EncryptedWhoAmI) 
                    ? _encryptionService.Decrypt(member.EncryptedWhoAmI) 
                    : null;
                RegistrationDate = member.RegistrationDate;

                // Check 2FA status
                Is2FAEnabled = await _twoFactorService.IsTwoFactorEnabledAsync(member.Id);
                if (Is2FAEnabled)
                {
                    var backupCodesStatus = await _twoFactorService.GetBackupCodesStatusAsync(member.Id);
                    RemainingBackupCodes = backupCodesStatus.RemainingCodes;
                }

                // Log data access
                var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "Unknown";
                var userAgent = HttpContext.Request.Headers["User-Agent"].ToString();
                var sessionToken = HttpContext.Session.GetString("SessionToken");
                
                await _auditService.LogDataAccessAsync(
                    member.Id, 
                    "Dashboard - User Profile", 
                    ipAddress, 
                    userAgent, 
                    sessionToken ?? "Unknown");

                _logger.LogInformation("Dashboard accessed by: {Email}", userEmail);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error decrypting user data for: {Email}", userEmail);
                TempData["ErrorMessage"] = "Error loading your profile data. Please contact support.";
            }

            return Page();
        }

        public async Task<IActionResult> OnGetDownloadResumeAsync()
        {
            var userEmail = HttpContext.Session.GetString("UserEmail");
            if (string.IsNullOrEmpty(userEmail))
            {
                return RedirectToPage("/Account/Login");
            }

            var member = await _context.Members
                .FirstOrDefaultAsync(m => m.Email == userEmail);

            if (member == null || string.IsNullOrEmpty(member.ResumePath))
            {
                return NotFound();
            }

            try
            {
                // Check if file exists
                if (!System.IO.File.Exists(member.ResumePath))
                {
                    return NotFound("Resume file not found.");
                }

                // Get file extension to determine content type
                var fileExtension = Path.GetExtension(member.ResumePath).ToLowerInvariant();
                var contentType = fileExtension switch
                {
                    ".pdf" => "application/pdf",
                    ".docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    ".jpg" or ".jpeg" => "image/jpeg",
                    ".png" => "image/png",
                    _ => "application/octet-stream"
                };

                var fileName = Path.GetFileName(member.ResumePath);
                var fileBytes = await System.IO.File.ReadAllBytesAsync(member.ResumePath);

                return File(fileBytes, contentType, fileName);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error downloading resume for user: {Email}", userEmail);
                return StatusCode(500, "Error downloading resume.");
            }
        }
    }
}
