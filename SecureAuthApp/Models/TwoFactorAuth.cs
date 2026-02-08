using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace SecureAuthApp.Models
{
    public class TwoFactorAuth
    {
        [Key]
        public int Id { get; set; }

        [Required]
        public int MemberId { get; set; }

        [ForeignKey("MemberId")]
        public Member? Member { get; set; }

        [Required]
        [StringLength(500)]
        public string SecretKey { get; set; } = string.Empty;

        public bool IsEnabled { get; set; } = false;

        public DateTime? EnabledAt { get; set; }

        [StringLength(500)]
        public string? BackupCodes { get; set; } // Encrypted backup codes

        public int FailedAttempts { get; set; } = 0;

        public DateTime? LastFailedAttempt { get; set; }
    }
}
