using System.ComponentModel.DataAnnotations;

namespace SecureAuthApp.ViewModels
{
    public class Setup2FAViewModel
    {
        public string SecretKey { get; set; } = string.Empty;
        public string QrCodeUrl { get; set; } = string.Empty;
        public List<string> BackupCodes { get; set; } = new List<string>();

        [Required(ErrorMessage = "Verification code is required")]
        [StringLength(6, MinimumLength = 6, ErrorMessage = "Code must be 6 digits")]
        [RegularExpression(@"^\d{6}$", ErrorMessage = "Code must be 6 digits")]
        public string VerificationCode { get; set; } = string.Empty;
    }

    public class Verify2FAViewModel
    {
        [Required(ErrorMessage = "Verification code is required")]
        [StringLength(10, MinimumLength = 6, ErrorMessage = "Code must be 6-10 characters")]
        public string Code { get; set; } = string.Empty;

        public bool RememberDevice { get; set; }
        
        public string? ReturnUrl { get; set; }
    }

    public class Disable2FAViewModel
    {
        [Required(ErrorMessage = "Password is required")]
        [DataType(DataType.Password)]
        public string Password { get; set; } = string.Empty;

        [Required(ErrorMessage = "Please confirm you want to disable 2FA")]
        public bool ConfirmDisable { get; set; }
    }
}
