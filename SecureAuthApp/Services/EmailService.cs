using System.Net;
using System.Net.Mail;
using Microsoft.Extensions.Configuration;

namespace SecureAuthApp.Services
{
    public class EmailService
    {
        private readonly IConfiguration _configuration;
        private readonly ILogger<EmailService> _logger;
        private readonly string _smtpHost;
        private readonly int _smtpPort;
        private readonly string _smtpUsername;
        private readonly string _smtpPassword;
        private readonly string _fromEmail;
        private readonly string _fromName;
        private readonly bool _useLocalTesting;

        public EmailService(IConfiguration configuration, ILogger<EmailService> logger)
        {
            _configuration = configuration;
            _logger = logger;
            
            // Read SMTP settings from appsettings.json
            _smtpHost = _configuration["Email:SmtpHost"] ?? "smtp.gmail.com";
            _smtpPort = int.Parse(_configuration["Email:SmtpPort"] ?? "587");
            _smtpUsername = _configuration["Email:SmtpUsername"] ?? "";
            _smtpPassword = _configuration["Email:SmtpPassword"] ?? "";
            _fromEmail = _configuration["Email:FromEmail"] ?? "noreply@secureauthapp.com";
            _fromName = _configuration["Email:FromName"] ?? "SecureAuthApp";
            _useLocalTesting = bool.Parse(_configuration["Email:UseLocalTesting"] ?? "true");
        }

        /// <summary>
        /// Sends password reset email with token link
        /// </summary>
        public async Task<bool> SendPasswordResetEmailAsync(string toEmail, string resetLink, string recipientName)
        {
            try
            {
                // For local testing, just log the email content
                if (_useLocalTesting)
                {
                    _logger.LogInformation(
                        "=== PASSWORD RESET EMAIL (LOCAL TESTING) ===\n" +
                        "To: {ToEmail}\n" +
                        "Subject: Password Reset Request\n" +
                        "Reset Link: {ResetLink}\n" +
                        "===========================================",
                        toEmail, resetLink);
                    
                    return true;
                }

                var subject = "Password Reset Request - SecureAuthApp";
                var body = $@"
<!DOCTYPE html>
<html>
<head>
    <style>
        body {{ font-family: Arial, sans-serif; line-height: 1.6; color: #333; }}
        .container {{ max-width: 600px; margin: 0 auto; padding: 20px; }}
        .header {{ background-color: #007bff; color: white; padding: 20px; text-align: center; border-radius: 5px 5px 0 0; }}
        .content {{ background-color: #f9f9f9; padding: 30px; border: 1px solid #ddd; }}
        .button {{ display: inline-block; padding: 12px 30px; background-color: #28a745; color: white; text-decoration: none; border-radius: 5px; margin: 20px 0; }}
        .footer {{ text-align: center; padding: 20px; color: #666; font-size: 12px; }}
        .warning {{ color: #dc3545; font-weight: bold; }}
    </style>
</head>
<body>
    <div class='container'>
        <div class='header'>
            <h2>Password Reset Request</h2>
        </div>
        <div class='content'>
            <p>Hello {recipientName},</p>
            <p>We received a request to reset your password for your SecureAuthApp account.</p>
            <p>Click the button below to reset your password:</p>
            <p style='text-align: center;'>
                <a href='{resetLink}' class='button'>Reset Password</a>
            </p>
            <p>Or copy and paste this link into your browser:</p>
            <p style='word-break: break-all; background-color: #f0f0f0; padding: 10px; border-radius: 3px;'>
                {resetLink}
            </p>
            <p class='warning'>⚠️ This link will expire in 1 minute.</p>
            <p><strong>If you didn't request a password reset, please ignore this email.</strong> Your password will remain unchanged.</p>
            <p>For security reasons, never share this link with anyone.</p>
        </div>
        <div class='footer'>
            <p>&copy; 2026 SecureAuthApp. All rights reserved.</p>
            <p>This is an automated message, please do not reply to this email.</p>
        </div>
    </div>
</body>
</html>";

                using (var client = new SmtpClient(_smtpHost, _smtpPort))
                {
                    client.EnableSsl = true;
                    client.Credentials = new NetworkCredential(_smtpUsername, _smtpPassword);

                    var mailMessage = new MailMessage
                    {
                        From = new MailAddress(_fromEmail, _fromName),
                        Subject = subject,
                        Body = body,
                        IsBodyHtml = true
                    };

                    mailMessage.To.Add(toEmail);

                    await client.SendMailAsync(mailMessage);
                    
                    _logger.LogInformation("Password reset email sent successfully to: {ToEmail}", toEmail);
                    return true;
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to send password reset email to: {ToEmail}", toEmail);
                return false;
            }
        }

        /// <summary>
        /// Sends 2FA setup email with QR code instructions
        /// </summary>
        public async Task<bool> SendTwoFactorSetupEmailAsync(string toEmail, string recipientName)
        {
            try
            {
                if (_useLocalTesting)
                {
                    _logger.LogInformation(
                        "=== 2FA SETUP EMAIL (LOCAL TESTING) ===\n" +
                        "To: {ToEmail}\n" +
                        "Subject: Two-Factor Authentication Enabled\n" +
                        "========================================",
                        toEmail);
                    
                    return true;
                }

                var subject = "Two-Factor Authentication Enabled - SecureAuthApp";
                var body = $@"
<!DOCTYPE html>
<html>
<head>
    <style>
        body {{ font-family: Arial, sans-serif; line-height: 1.6; color: #333; }}
        .container {{ max-width: 600px; margin: 0 auto; padding: 20px; }}
        .header {{ background-color: #28a745; color: white; padding: 20px; text-align: center; border-radius: 5px 5px 0 0; }}
        .content {{ background-color: #f9f9f9; padding: 30px; border: 1px solid #ddd; }}
        .footer {{ text-align: center; padding: 20px; color: #666; font-size: 12px; }}
    </style>
</head>
<body>
    <div class='container'>
        <div class='header'>
            <h2>🔒 Two-Factor Authentication Enabled</h2>
        </div>
        <div class='content'>
            <p>Hello {recipientName},</p>
            <p><strong>Two-Factor Authentication (2FA) has been successfully enabled</strong> on your SecureAuthApp account.</p>
            <p>Your account now has an extra layer of security. You'll need to enter a verification code from your authenticator app each time you log in.</p>
            <p><strong>Important:</strong></p>
            <ul>
                <li>Keep your authenticator app secure</li>
                <li>Save your backup codes in a safe place</li>
                <li>Never share your codes with anyone</li>
            </ul>
            <p>If you didn't enable 2FA, please contact support immediately.</p>
        </div>
        <div class='footer'>
            <p>&copy; 2026 SecureAuthApp. All rights reserved.</p>
        </div>
    </div>
</body>
</html>";

                using (var client = new SmtpClient(_smtpHost, _smtpPort))
                {
                    client.EnableSsl = true;
                    client.Credentials = new NetworkCredential(_smtpUsername, _smtpPassword);

                    var mailMessage = new MailMessage
                    {
                        From = new MailAddress(_fromEmail, _fromName),
                        Subject = subject,
                        Body = body,
                        IsBodyHtml = true
                    };

                    mailMessage.To.Add(toEmail);

                    await client.SendMailAsync(mailMessage);
                    
                    _logger.LogInformation("2FA setup email sent successfully to: {ToEmail}", toEmail);
                    return true;
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to send 2FA setup email to: {ToEmail}", toEmail);
                return false;
            }
        }

        /// <summary>
        /// Sends password changed notification email
        /// </summary>
        public async Task<bool> SendPasswordChangedNotificationAsync(string toEmail, string recipientName, string ipAddress)
        {
            try
            {
                if (_useLocalTesting)
                {
                    _logger.LogInformation(
                        "=== PASSWORD CHANGED EMAIL (LOCAL TESTING) ===\n" +
                        "To: {ToEmail}\n" +
                        "Subject: Password Changed Successfully\n" +
                        "IP Address: {IpAddress}\n" +
                        "===============================================",
                        toEmail, ipAddress);
                    
                    return true;
                }

                var subject = "Password Changed Successfully - SecureAuthApp";
                var body = $@"
<!DOCTYPE html>
<html>
<head>
    <style>
        body {{ font-family: Arial, sans-serif; line-height: 1.6; color: #333; }}
        .container {{ max-width: 600px; margin: 0 auto; padding: 20px; }}
        .header {{ background-color: #17a2b8; color: white; padding: 20px; text-align: center; border-radius: 5px 5px 0 0; }}
        .content {{ background-color: #f9f9f9; padding: 30px; border: 1px solid #ddd; }}
        .footer {{ text-align: center; padding: 20px; color: #666; font-size: 12px; }}
        .warning {{ color: #dc3545; }}
    </style>
</head>
<body>
    <div class='container'>
        <div class='header'>
            <h2>Password Changed Successfully</h2>
        </div>
        <div class='content'>
            <p>Hello {recipientName},</p>
            <p>Your password was successfully changed on <strong>{DateTime.UtcNow:yyyy-MM-dd HH:mm:ss} UTC</strong>.</p>
            <p><strong>Change Details:</strong></p>
            <ul>
                <li>IP Address: {ipAddress}</li>
                <li>Timestamp: {DateTime.UtcNow:yyyy-MM-dd HH:mm:ss} UTC</li>
            </ul>
            <p class='warning'><strong>⚠️ If you didn't make this change, your account may be compromised.</strong></p>
            <p>Please reset your password immediately and contact support.</p>
        </div>
        <div class='footer'>
            <p>&copy; 2026 SecureAuthApp. All rights reserved.</p>
        </div>
    </div>
</body>
</html>";

                using (var client = new SmtpClient(_smtpHost, _smtpPort))
                {
                    client.EnableSsl = true;
                    client.Credentials = new NetworkCredential(_smtpUsername, _smtpPassword);

                    var mailMessage = new MailMessage
                    {
                        From = new MailAddress(_fromEmail, _fromName),
                        Subject = subject,
                        Body = body,
                        IsBodyHtml = true
                    };

                    mailMessage.To.Add(toEmail);

                    await client.SendMailAsync(mailMessage);
                    
                    _logger.LogInformation("Password changed notification sent successfully to: {ToEmail}", toEmail);
                    return true;
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to send password changed notification to: {ToEmail}", toEmail);
                return false;
            }
        }
    }
}
