namespace SecureAuthApp.Services
{
    public static class AuditActivityType
    {
        public const string Registration = "Registration";
        public const string Login = "Login";
        public const string Logout = "Logout";
        public const string AccountLockout = "AccountLockout";
        public const string SessionCreated = "SessionCreated";
        public const string SessionTimeout = "SessionTimeout";
        public const string DataAccess = "DataAccess";
        public const string MultipleSessionDetected = "MultipleSessionDetected";
        public const string PasswordChanged = "PasswordChanged";
        public const string PasswordChangeFailed = "PasswordChangeFailed";
        public const string PasswordResetRequested = "PasswordResetRequested";
        public const string PasswordResetCompleted = "PasswordResetCompleted";
        public const string TwoFactorEnabled = "TwoFactorEnabled";
        public const string TwoFactorDisabled = "TwoFactorDisabled";
        public const string TwoFactorVerified = "TwoFactorVerified";
        public const string TwoFactorFailed = "TwoFactorFailed";
    }
}
