using Microsoft.EntityFrameworkCore;
using SecureAuthApp.Models;

namespace SecureAuthApp.Data
{
    public class ApplicationDbContext : DbContext
    {
        public ApplicationDbContext(DbContextOptions<ApplicationDbContext> options)
            : base(options)
        {
        }

        public DbSet<Member> Members { get; set; }
        public DbSet<UserSession> UserSessions { get; set; }
        public DbSet<AuditLog> AuditLogs { get; set; }
        public DbSet<PasswordHistory> PasswordHistories { get; set; }
        public DbSet<PasswordResetToken> PasswordResetTokens { get; set; }
        public DbSet<TwoFactorAuth> TwoFactorAuths { get; set; }

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);

            // Create unique index on Email
            modelBuilder.Entity<Member>()
                .HasIndex(m => m.Email)
                .IsUnique();

            // Configure UserSession relationships
            modelBuilder.Entity<UserSession>()
                .HasOne(s => s.Member)
                .WithMany()
                .HasForeignKey(s => s.MemberId)
                .OnDelete(DeleteBehavior.Cascade);

            // Create index on SessionToken for faster lookups
            modelBuilder.Entity<UserSession>()
                .HasIndex(s => s.SessionToken);

            // Create index on MemberId and IsActive for faster session queries
            modelBuilder.Entity<UserSession>()
                .HasIndex(s => new { s.MemberId, s.IsActive });

            // Configure AuditLog relationships
            modelBuilder.Entity<AuditLog>()
                .HasOne(a => a.Member)
                .WithMany()
                .HasForeignKey(a => a.MemberId)
                .OnDelete(DeleteBehavior.Cascade);

            // Create index on MemberId for faster audit log queries
            modelBuilder.Entity<AuditLog>()
                .HasIndex(a => a.MemberId);

            // Create index on ActivityType and Timestamp for reporting
            modelBuilder.Entity<AuditLog>()
                .HasIndex(a => new { a.ActivityType, a.Timestamp });

            // Create index on SessionToken for session-based audit queries
            modelBuilder.Entity<AuditLog>()
                .HasIndex(a => a.SessionToken);

            // Configure PasswordHistory relationships
            modelBuilder.Entity<PasswordHistory>()
                .HasOne(p => p.Member)
                .WithMany()
                .HasForeignKey(p => p.MemberId)
                .OnDelete(DeleteBehavior.Cascade);

            // Create index on MemberId for password history queries
            modelBuilder.Entity<PasswordHistory>()
                .HasIndex(p => new { p.MemberId, p.CreatedAt });

            // Configure PasswordResetToken relationships
            modelBuilder.Entity<PasswordResetToken>()
                .HasOne(p => p.Member)
                .WithMany()
                .HasForeignKey(p => p.MemberId)
                .OnDelete(DeleteBehavior.Cascade);

            // Create index on Token for faster lookups
            modelBuilder.Entity<PasswordResetToken>()
                .HasIndex(p => p.Token);

            // Configure TwoFactorAuth relationships (one-to-one)
            modelBuilder.Entity<TwoFactorAuth>()
                .HasOne(t => t.Member)
                .WithMany()
                .HasForeignKey(t => t.MemberId)
                .OnDelete(DeleteBehavior.Cascade);

            // Create unique index on MemberId for TwoFactorAuth
            modelBuilder.Entity<TwoFactorAuth>()
                .HasIndex(t => t.MemberId)
                .IsUnique();
        }
    }
}
