using System.Text.RegularExpressions;
using System.Web;

namespace SecureAuthApp.Services
{
    /// <summary>
    /// Service for input validation, sanitization, and encoding to prevent injection attacks
    /// </summary>
    public class InputValidationService
    {
        private readonly ILogger<InputValidationService> _logger;

        public InputValidationService(ILogger<InputValidationService> logger)
        {
            _logger = logger;
        }

        #region SQL Injection Prevention

        /// <summary>
        /// Validates input for potential SQL injection patterns
        /// Note: Entity Framework Core already uses parameterized queries, this is an additional check
        /// </summary>
        public bool ContainsSqlInjectionPattern(string input)
        {
            if (string.IsNullOrWhiteSpace(input))
                return false;

            // Common SQL injection patterns
            var sqlPatterns = new[]
            {
                @"(\bOR\b|\bAND\b).*[=<>]",           // OR/AND with comparisons
                @";\s*(DROP|DELETE|INSERT|UPDATE|ALTER|CREATE|EXEC|EXECUTE)\b",
                @"--",                                 // SQL comments
                @"/\*.*\*/",                          // Multi-line comments
                @"xp_",                                // Extended stored procedures
                @"sp_",                                // System stored procedures
                @"0x[0-9a-f]+",                       // Hexadecimal values
                @"UNION.*SELECT",                     // UNION attacks
                @"WAITFOR\s+DELAY",                   // Time-based attacks
                @"BENCHMARK\s*\(",                    // MySQL benchmark attacks
                @"SLEEP\s*\(",                        // Sleep attacks
            };

            foreach (var pattern in sqlPatterns)
            {
                if (Regex.IsMatch(input, pattern, RegexOptions.IgnoreCase))
                {
                    _logger.LogWarning("Potential SQL injection detected in input: {Pattern}", pattern);
                    return true;
                }
            }

            return false;
        }

        #endregion

        #region XSS Prevention

        /// <summary>
        /// Sanitizes HTML content to prevent XSS attacks
        /// Removes dangerous tags and attributes
        /// </summary>
        public string SanitizeHtml(string input)
        {
            if (string.IsNullOrWhiteSpace(input))
                return input;

            // Remove script tags and their content
            input = Regex.Replace(input, @"<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>", 
                string.Empty, RegexOptions.IgnoreCase);

            // Remove event handlers (onclick, onerror, etc.)
            input = Regex.Replace(input, @"\bon\w+\s*=\s*[""'][^""']*[""']", 
                string.Empty, RegexOptions.IgnoreCase);

            // Remove javascript: protocol
            input = Regex.Replace(input, @"javascript:", 
                string.Empty, RegexOptions.IgnoreCase);

            // Remove iframe tags
            input = Regex.Replace(input, @"<iframe\b[^<]*(?:(?!<\/iframe>)<[^<]*)*<\/iframe>", 
                string.Empty, RegexOptions.IgnoreCase);

            // Remove object and embed tags
            input = Regex.Replace(input, @"<(object|embed)[^>]*>", 
                string.Empty, RegexOptions.IgnoreCase);

            // Encode remaining HTML entities
            input = HttpUtility.HtmlEncode(input);

            return input;
        }

        /// <summary>
        /// Checks if input contains potential XSS patterns
        /// </summary>
        public bool ContainsXssPattern(string input)
        {
            if (string.IsNullOrWhiteSpace(input))
                return false;

            var xssPatterns = new[]
            {
                @"<script[^>]*>.*?</script>",         // Script tags
                @"javascript:",                        // JavaScript protocol
                @"on\w+\s*=",                         // Event handlers (onclick, onerror)
                @"<iframe",                           // Iframes
                @"<object",                           // Object tags
                @"<embed",                            // Embed tags
                @"<link",                             // Link tags (can load external CSS)
                @"<meta",                             // Meta tags
                @"<img[^>]+src[^>]*>",               // Image with suspicious src
                @"eval\s*\(",                         // Eval function
                @"expression\s*\(",                   // CSS expressions
                @"vbscript:",                         // VBScript protocol
                @"data:text/html",                    // Data URI with HTML
            };

            foreach (var pattern in xssPatterns)
            {
                if (Regex.IsMatch(input, pattern, RegexOptions.IgnoreCase))
                {
                    _logger.LogWarning("Potential XSS attack detected in input: {Pattern}", pattern);
                    return true;
                }
            }

            return false;
        }

        /// <summary>
        /// Encodes string for safe HTML output
        /// </summary>
        public string HtmlEncode(string input)
        {
            return string.IsNullOrEmpty(input) ? input : HttpUtility.HtmlEncode(input);
        }

        /// <summary>
        /// Encodes string for safe JavaScript output
        /// </summary>
        public string JavaScriptEncode(string input)
        {
            if (string.IsNullOrEmpty(input))
                return input;

            return input
                .Replace("\\", "\\\\")
                .Replace("'", "\\'")
                .Replace("\"", "\\\"")
                .Replace("\r", "\\r")
                .Replace("\n", "\\n")
                .Replace("<", "\\x3C")
                .Replace(">", "\\x3E")
                .Replace("&", "\\x26");
        }

        /// <summary>
        /// Encodes string for safe URL inclusion
        /// </summary>
        public string UrlEncode(string input)
        {
            return string.IsNullOrEmpty(input) ? input : HttpUtility.UrlEncode(input);
        }

        #endregion

        #region Input Validation

        /// <summary>
        /// Validates email format
        /// </summary>
        public bool IsValidEmail(string email)
        {
            if (string.IsNullOrWhiteSpace(email))
                return false;

            try
            {
                var emailPattern = @"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$";
                return Regex.IsMatch(email, emailPattern);
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Validates phone number format (Singapore format)
        /// </summary>
        public bool IsValidPhoneNumber(string phone)
        {
            if (string.IsNullOrWhiteSpace(phone))
                return false;

            // Singapore phone numbers: 8 digits starting with 6, 8, or 9
            // Or with +65 prefix
            var patterns = new[]
            {
                @"^[689]\d{7}$",                      // 8XXXXXXX
                @"^\+65[689]\d{7}$",                  // +658XXXXXXX
                @"^\(\+65\)[689]\d{7}$",             // (+65)8XXXXXXX
                @"^\+65\s[689]\d{3}\s\d{4}$"         // +65 8XXX XXXX
            };

            return patterns.Any(pattern => Regex.IsMatch(phone, pattern));
        }

        /// <summary>
        /// Validates NRIC format (Singapore)
        /// </summary>
        public bool IsValidNric(string nric)
        {
            if (string.IsNullOrWhiteSpace(nric))
                return false;

            // Singapore NRIC: S/T/F/G + 7 digits + letter
            var nricPattern = @"^[STFG]\d{7}[A-Z]$";
            
            if (!Regex.IsMatch(nric.ToUpper(), nricPattern))
                return false;

            // Validate checksum
            return ValidateNricChecksum(nric.ToUpper());
        }

        private bool ValidateNricChecksum(string nric)
        {
            var weights = new[] { 2, 7, 6, 5, 4, 3, 2 };
            var stChecksums = "JZIHGFEDCBA";
            var fgChecksums = "XWUTRQPNMLK";

            var prefix = nric[0];
            var digits = nric.Substring(1, 7);
            var checksum = nric[8];

            var sum = 0;
            for (int i = 0; i < 7; i++)
            {
                sum += (digits[i] - '0') * weights[i];
            }

            if (prefix == 'T' || prefix == 'G')
                sum += 4;

            var remainder = sum % 11;
            var expectedChecksum = (prefix == 'S' || prefix == 'T') 
                ? stChecksums[remainder] 
                : fgChecksums[remainder];

            return checksum == expectedChecksum;
        }

        /// <summary>
        /// Validates date is within reasonable range
        /// </summary>
        public bool IsValidDateOfBirth(DateTime date)
        {
            var minDate = DateTime.Now.AddYears(-150); // 150 years ago
            var maxDate = DateTime.Now.AddYears(-13);  // Minimum age 13
            
            return date >= minDate && date <= maxDate;
        }

        /// <summary>
        /// Validates string length
        /// </summary>
        public bool IsValidLength(string input, int minLength, int maxLength)
        {
            if (string.IsNullOrEmpty(input))
                return minLength == 0;

            return input.Length >= minLength && input.Length <= maxLength;
        }

        /// <summary>
        /// Sanitizes text input by removing dangerous characters
        /// </summary>
        public string SanitizeTextInput(string input)
        {
            if (string.IsNullOrWhiteSpace(input))
                return input;

            // Remove null bytes
            input = input.Replace("\0", string.Empty);

            // Trim whitespace
            input = input.Trim();

            // Remove control characters except newline and tab
            input = Regex.Replace(input, @"[\x00-\x08\x0B\x0C\x0E-\x1F]", string.Empty);

            return input;
        }

        /// <summary>
        /// Validates that input doesn't contain path traversal attempts
        /// </summary>
        public bool ContainsPathTraversal(string input)
        {
            if (string.IsNullOrWhiteSpace(input))
                return false;

            var pathTraversalPatterns = new[]
            {
                @"\.\.",              // Parent directory
                @"\\",                // Windows path separator
                @"//",                // Multiple slashes
                @"%2e%2e",           // URL encoded ..
                @"%5c",              // URL encoded backslash
                @"\.\\",             // Mixed separators
            };

            return pathTraversalPatterns.Any(pattern => 
                input.Contains(pattern, StringComparison.OrdinalIgnoreCase));
        }

        #endregion

        #region Comprehensive Validation

        /// <summary>
        /// Performs comprehensive validation on user input
        /// Returns validation result with specific error messages
        /// </summary>
        public ValidationResult ValidateInput(string input, ValidationOptions options)
        {
            var result = new ValidationResult { IsValid = true };

            if (string.IsNullOrWhiteSpace(input))
            {
                if (options.Required)
                {
                    result.IsValid = false;
                    result.ErrorMessage = $"{options.FieldName} is required.";
                }
                return result;
            }

            // Length validation
            if (!IsValidLength(input, options.MinLength, options.MaxLength))
            {
                result.IsValid = false;
                result.ErrorMessage = $"{options.FieldName} must be between {options.MinLength} and {options.MaxLength} characters.";
                return result;
            }

            // SQL Injection check
            if (options.CheckSqlInjection && ContainsSqlInjectionPattern(input))
            {
                result.IsValid = false;
                result.ErrorMessage = $"{options.FieldName} contains invalid characters.";
                result.ThreatType = "SQLi";
                _logger.LogWarning("SQL Injection attempt detected in {FieldName}", options.FieldName);
                return result;
            }

            // XSS check
            if (options.CheckXss && ContainsXssPattern(input))
            {
                result.IsValid = false;
                result.ErrorMessage = $"{options.FieldName} contains potentially dangerous content.";
                result.ThreatType = "XSS";
                _logger.LogWarning("XSS attempt detected in {FieldName}", options.FieldName);
                return result;
            }

            // Path traversal check
            if (options.CheckPathTraversal && ContainsPathTraversal(input))
            {
                result.IsValid = false;
                result.ErrorMessage = $"{options.FieldName} contains invalid path characters.";
                result.ThreatType = "PathTraversal";
                _logger.LogWarning("Path traversal attempt detected in {FieldName}", options.FieldName);
                return result;
            }

            // Custom pattern validation
            if (!string.IsNullOrEmpty(options.Pattern))
            {
                if (!Regex.IsMatch(input, options.Pattern))
                {
                    result.IsValid = false;
                    result.ErrorMessage = options.PatternErrorMessage ?? 
                        $"{options.FieldName} format is invalid.";
                    return result;
                }
            }

            // Sanitize if requested
            if (options.SanitizeHtml)
            {
                result.SanitizedValue = SanitizeHtml(input);
            }
            else
            {
                result.SanitizedValue = SanitizeTextInput(input);
            }

            return result;
        }

        #endregion
    }

    #region Supporting Classes

    public class ValidationOptions
    {
        public string FieldName { get; set; } = "Field";
        public bool Required { get; set; } = true;
        public int MinLength { get; set; } = 0;
        public int MaxLength { get; set; } = int.MaxValue;
        public bool CheckSqlInjection { get; set; } = true;
        public bool CheckXss { get; set; } = true;
        public bool CheckPathTraversal { get; set; } = false;
        public bool SanitizeHtml { get; set; } = false;
        public string? Pattern { get; set; }
        public string? PatternErrorMessage { get; set; }
    }

    public class ValidationResult
    {
        public bool IsValid { get; set; }
        public string? ErrorMessage { get; set; }
        public string? SanitizedValue { get; set; }
        public string? ThreatType { get; set; }
    }

    #endregion
}
