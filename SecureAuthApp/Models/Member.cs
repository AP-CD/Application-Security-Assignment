using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace SecureAuthApp.Models
{
    public class Member
    {
        [Key]
        public int Id { get; set; }

        [Required(ErrorMessage = "First name is required")]
        [StringLength(500)] // Encrypted data will be longer
        [Display(Name = "First Name")]
        public string EncryptedFirstName { get; set; } = string.Empty;

        [Required(ErrorMessage = "Last name is required")]
        [StringLength(500)] // Encrypted data will be longer
        [Display(Name = "Last Name")]
        public string EncryptedLastName { get; set; } = string.Empty;

        [Required(ErrorMessage = "Gender is required")]
        [StringLength(500)] // Encrypted data will be longer
        public string EncryptedGender { get; set; } = string.Empty;

        [Required(ErrorMessage = "NRIC is required")]
        [StringLength(500)] // Encrypted NRIC will be longer
        [Display(Name = "NRIC")]
        public string EncryptedNRIC { get; set; } = string.Empty;

        [Required(ErrorMessage = "Email is required")]
        [EmailAddress(ErrorMessage = "Invalid email address")]
        [StringLength(100)]
        [Display(Name = "Email Address")]
        public string Email { get; set; } = string.Empty;

        [Required(ErrorMessage = "Password is required")]
        [StringLength(255)]
        [DataType(DataType.Password)]
        public string Password { get; set; } = string.Empty;

        [Required(ErrorMessage = "Date of birth is required")]
        [StringLength(500)] // Encrypted data will be longer
        [Display(Name = "Date of Birth")]
        public string EncryptedDateOfBirth { get; set; } = string.Empty;

        [StringLength(255)]
        [Display(Name = "Resume Path")]
        public string? ResumePath { get; set; }

        [Display(Name = "Who Am I")]
        public string? EncryptedWhoAmI { get; set; }

        [Display(Name = "Registration Date")]
        public DateTime RegistrationDate { get; set; } = DateTime.Now;

        // Rate Limiting Fields
        public int FailedLoginAttempts { get; set; } = 0;

        public DateTime? AccountLockedUntil { get; set; }

        public DateTime? LastLoginAttempt { get; set; }

        // Password Policy Fields
        public DateTime? LastPasswordChange { get; set; }

        public DateTime? PasswordExpiresAt { get; set; }

        // 2FA Fields
        public bool TwoFactorEnabled { get; set; } = false;
    }
}
