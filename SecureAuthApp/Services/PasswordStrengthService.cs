namespace SecureAuthApp.Services
{
    public class PasswordStrengthService
    {
        public PasswordStrengthResult CheckPasswordStrength(string password)
        {
            if (string.IsNullOrEmpty(password))
            {
                return new PasswordStrengthResult
                {
                    Strength = "Weak",
                    Score = 0,
                    Feedback = new List<string> { "Password is required" }
                };
            }

            var feedback = new List<string>();
            var score = 0;

            // Check length
            if (password.Length < 12)
            {
                feedback.Add($"Password must be at least 12 characters (current: {password.Length})");
            }
            else if (password.Length >= 12 && password.Length < 16)
            {
                score += 20;
            }
            else if (password.Length >= 16)
            {
                score += 30;
                feedback.Add("✓ Excellent length");
            }

            // Check for lowercase
            if (!password.Any(char.IsLower))
            {
                feedback.Add("Add lowercase letters (a-z)");
            }
            else
            {
                score += 15;
                feedback.Add("✓ Contains lowercase");
            }

            // Check for uppercase
            if (!password.Any(char.IsUpper))
            {
                feedback.Add("Add uppercase letters (A-Z)");
            }
            else
            {
                score += 15;
                feedback.Add("✓ Contains uppercase");
            }

            // Check for digits
            if (!password.Any(char.IsDigit))
            {
                feedback.Add("Add numbers (0-9)");
            }
            else
            {
                score += 15;
                feedback.Add("✓ Contains numbers");
            }

            // Check for special characters
            var specialChars = "@$!%*?&_#^()-+=";
            if (!password.Any(c => specialChars.Contains(c)))
            {
                feedback.Add("Add special characters (@$!%*?&_#^()-+=)");
            }
            else
            {
                score += 15;
                feedback.Add("✓ Contains special characters");
            }

            // Additional strength checks
            if (password.Length >= 12 && password.Distinct().Count() >= 8)
            {
                score += 10;
                feedback.Add("✓ Good character variety");
            }

            // Check for common patterns
            if (ContainsCommonPatterns(password))
            {
                score -= 20;
                feedback.Add("⚠ Contains common patterns - avoid sequential or repeated characters");
            }

            // Determine strength
            string strength;
            if (score < 40)
                strength = "Weak";
            else if (score < 70)
                strength = "Medium";
            else if (score < 90)
                strength = "Strong";
            else
                strength = "Very Strong";

            return new PasswordStrengthResult
            {
                Strength = strength,
                Score = Math.Max(0, Math.Min(100, score)),
                Feedback = feedback
            };
        }

        private bool ContainsCommonPatterns(string password)
        {
            var commonPatterns = new[]
            {
                "123", "234", "345", "456", "567", "678", "789",
                "abc", "bcd", "cde", "def", "efg", "fgh",
                "password", "admin", "user", "test"
            };

            var lowerPassword = password.ToLower();
            return commonPatterns.Any(pattern => lowerPassword.Contains(pattern));
        }
    }

    public class PasswordStrengthResult
    {
        public string Strength { get; set; } = string.Empty;
        public int Score { get; set; }
        public List<string> Feedback { get; set; } = new List<string>();
    }
}
