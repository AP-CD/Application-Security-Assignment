using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace SecureAuthApp.Models
{
    public class AuditLog
    {
        [Key]
        public int Id { get; set; }

        public int? MemberId { get; set; }

        [ForeignKey("MemberId")]
        public Member? Member { get; set; }

        [Required]
        [StringLength(100)]
        public string ActivityType { get; set; } = string.Empty; // Login, Logout, Registration, DataAccess, etc.

        [StringLength(500)]
        public string Description { get; set; } = string.Empty;

        [StringLength(200)]
        public string? IpAddress { get; set; }

        [StringLength(500)]
        public string? UserAgent { get; set; }

        [Required]
        public DateTime Timestamp { get; set; } = DateTime.UtcNow;

        [StringLength(1000)]
        public string? AdditionalDetails { get; set; } // JSON or other structured data

        [StringLength(100)]
        public string? SessionToken { get; set; }

        [StringLength(50)]
        public string? Result { get; set; } // Success, Failed, Error, etc.
    }
}
