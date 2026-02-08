using System.Text.Json;

namespace SecureAuthApp.Services
{
    public class ReCaptchaService
    {
        private readonly IConfiguration _configuration;
        private readonly IHttpClientFactory _httpClientFactory;
        private readonly ILogger<ReCaptchaService> _logger;
        private const string RecaptchaVerifyUrl = "https://www.google.com/recaptcha/api/siteverify";

        public ReCaptchaService(
            IConfiguration configuration,
            IHttpClientFactory httpClientFactory,
            ILogger<ReCaptchaService> logger)
        {
            _configuration = configuration;
            _httpClientFactory = httpClientFactory;
            _logger = logger;
        }

        /// <summary>
        /// Verify reCAPTCHA v3 token with Google's API
        /// </summary>
        /// <param name="token">The reCAPTCHA token from the client</param>
        /// <param name="remoteIp">Optional remote IP address</param>
        /// <returns>ReCaptchaResponse with score and success status</returns>
        public async Task<ReCaptchaResponse> VerifyTokenAsync(string token, string? remoteIp = null)
        {
            try
            {
                var secretKey = _configuration["ReCaptcha:SecretKey"];
                
                if (string.IsNullOrEmpty(secretKey))
                {
                    _logger.LogError("reCAPTCHA SecretKey is not configured in appsettings.json");
                    return new ReCaptchaResponse
                    {
                        Success = false,
                        ErrorCodes = new[] { "missing-secret-key" }
                    };
                }

                if (string.IsNullOrEmpty(token))
                {
                    _logger.LogWarning("reCAPTCHA token is empty or null");
                    return new ReCaptchaResponse
                    {
                        Success = false,
                        ErrorCodes = new[] { "missing-input-response" }
                    };
                }

                _logger.LogInformation("Verifying reCAPTCHA token: {Token}", token.Substring(0, Math.Min(20, token.Length)) + "...");

                var httpClient = _httpClientFactory.CreateClient();
                
                var requestData = new Dictionary<string, string>
                {
                    { "secret", secretKey },
                    { "response", token }
                };

                if (!string.IsNullOrEmpty(remoteIp))
                {
                    requestData.Add("remoteip", remoteIp);
                }

                var response = await httpClient.PostAsync(
                    RecaptchaVerifyUrl,
                    new FormUrlEncodedContent(requestData)
                );

                var jsonResponse = await response.Content.ReadAsStringAsync();
                _logger.LogInformation("reCAPTCHA API response: {Response}", jsonResponse);
                
                var result = JsonSerializer.Deserialize<ReCaptchaResponse>(
                    jsonResponse,
                    new JsonSerializerOptions { PropertyNameCaseInsensitive = true }
                );

                if (result != null)
                {
                    _logger.LogInformation(
                        "reCAPTCHA verification: Success={Success}, Score={Score}, Action={Action}, ErrorCodes={ErrorCodes}",
                        result.Success, result.Score, result.Action, result.ErrorCodes != null ? string.Join(", ", result.ErrorCodes) : "none"
                    );

                    return result;
                }

                _logger.LogWarning("Failed to deserialize reCAPTCHA response: {Response}", jsonResponse);
                return new ReCaptchaResponse { Success = false };
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error verifying reCAPTCHA token");
                return new ReCaptchaResponse
                {
                    Success = false,
                    ErrorCodes = new[] { "exception-during-verification" }
                };
            }
        }

        /// <summary>
        /// Check if the reCAPTCHA score meets the minimum threshold
        /// </summary>
        /// <param name="token">The reCAPTCHA token</param>
        /// <param name="action">Expected action name (e.g., "login", "register")</param>
        /// <param name="minimumScore">Minimum acceptable score (0.0 to 1.0), default 0.5</param>
        /// <returns>True if verification passes, false otherwise</returns>
        public async Task<(bool IsValid, double Score, string? Message)> ValidateAsync(
            string token,
            string action,
            double minimumScore = 0.5)
        {
            if (string.IsNullOrWhiteSpace(token))
            {
                _logger.LogWarning("reCAPTCHA token is empty or null");
                return (false, 0.0, "reCAPTCHA token is missing");
            }

            var response = await VerifyTokenAsync(token);

            if (!response.Success)
            {
                var errors = response.ErrorCodes != null ? string.Join(", ", response.ErrorCodes) : "unknown";
                _logger.LogWarning("reCAPTCHA verification failed: {Errors}", errors);
                return (false, 0.0, $"reCAPTCHA verification failed: {errors}");
            }

            // Verify the action matches
            if (!string.IsNullOrEmpty(action) && response.Action != action)
            {
                _logger.LogWarning(
                    "reCAPTCHA action mismatch: Expected={Expected}, Actual={Actual}",
                    action, response.Action
                );
                return (false, response.Score, "reCAPTCHA action mismatch");
            }

            // Check score threshold
            if (response.Score < minimumScore)
            {
                _logger.LogWarning(
                    "reCAPTCHA score too low: Score={Score}, Minimum={Minimum}",
                    response.Score, minimumScore
                );
                return (false, response.Score, $"reCAPTCHA score too low: {response.Score:F2}");
            }

            _logger.LogInformation(
                "reCAPTCHA validation passed: Score={Score}, Action={Action}",
                response.Score, response.Action
            );

            return (true, response.Score, null);
        }
    }

    /// <summary>
    /// Response from Google reCAPTCHA API
    /// </summary>
    public class ReCaptchaResponse
    {
        public bool Success { get; set; }
        
        public double Score { get; set; }
        
        public string? Action { get; set; }
        
        public DateTime ChallengeTs { get; set; }
        
        public string? Hostname { get; set; }
        
        public string[]? ErrorCodes { get; set; }
    }
}
