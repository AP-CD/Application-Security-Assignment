using SecureAuthApp.Services;

namespace SecureAuthApp.Middleware
{
    public class SessionValidationMiddleware
    {
        private readonly RequestDelegate _next;
        private readonly ILogger<SessionValidationMiddleware> _logger;

        public SessionValidationMiddleware(RequestDelegate next, ILogger<SessionValidationMiddleware> logger)
        {
            _next = next;
            _logger = logger;
        }

        public async Task InvokeAsync(HttpContext context, SessionManagementService sessionService, AuditService auditService)
        {
            // Skip validation for public pages
            var path = context.Request.Path.Value?.ToLower() ?? "";
            var publicPaths = new[] { "/account/login", "/account/register", "/", "/account/logout" };
            
            if (publicPaths.Any(p => path.StartsWith(p)) || 
                path.Contains("/css/") || 
                path.Contains("/js/") || 
                path.Contains("/lib/") ||
                path.Contains("/uploads/"))
            {
                await _next(context);
                return;
            }

            // Check for protected routes (Dashboard and other Account pages)
            if (path.StartsWith("/account/dashboard") || path.Contains("/account/"))
            {
                // Add cache control headers to prevent caching of protected pages
                context.Response.Headers["Cache-Control"] = "no-cache, no-store, must-revalidate";
                context.Response.Headers["Pragma"] = "no-cache";
                context.Response.Headers["Expires"] = "0";

                var sessionToken = context.Session.GetString("SessionToken");
                var sessionAuthToken = context.Session.GetString("AuthToken");

                if (string.IsNullOrEmpty(sessionToken))
                {
                    // No session token - redirect to login
                    _logger.LogWarning("No session token found. Redirecting to login.");
                    context.Response.Redirect("/Account/Login");
                    return;
                }
                
                // Anti-session-fixation check: Verify AuthCookie matches session
                var authCookie = context.Request.Cookies["AuthCookie"];
                if (string.IsNullOrEmpty(authCookie) || authCookie != sessionAuthToken)
                {
                    _logger.LogWarning("Session fixation attempt detected. AuthCookie mismatch.");
                    context.Session.Clear();
                    context.Response.Cookies.Delete("AuthCookie");
                    context.Response.Redirect("/Account/Login");
                    return;
                }

                // Validate session
                var (isValid, reason) = await sessionService.ValidateSessionAsync(sessionToken);

                if (!isValid)
                {
                    // Session invalid or expired - clear and redirect
                    _logger.LogWarning("Session invalid for token {Token}: {Reason}. Redirecting to login.", 
                        sessionToken.Substring(0, Math.Min(10, sessionToken.Length)), reason);
                    
                    // Log session timeout
                    var userId = context.Session.GetInt32("UserId");
                    if (userId.HasValue)
                    {
                        await auditService.LogSessionTimeoutAsync(userId.Value, reason ?? "Unknown", sessionToken);
                    }
                    
                    // Save timeout message before clearing session
                    var timeoutMessage = reason?.Contains("logout", StringComparison.OrdinalIgnoreCase) == true 
                        ? "This session has been logged out. Please login again."
                        : reason?.Contains("timeout", StringComparison.OrdinalIgnoreCase) == true 
                            ? "Your session has expired due to inactivity. Please login again." 
                            : "Your session is no longer valid. Please login again.";
                    
                    // Clear session completely
                    context.Session.Clear();
                    
                    // Set timeout message after clearing
                    context.Session.SetString("TimeoutMessage", timeoutMessage);
                    await context.Session.CommitAsync();

                    context.Response.Redirect("/Account/Login");
                    return;
                }

                // Session is valid - continue
                await _next(context);
                return;
            }

            // For all other pages, just pass through
            await _next(context);
        }
    }

    public static class SessionValidationMiddlewareExtensions
    {
        public static IApplicationBuilder UseSessionValidation(this IApplicationBuilder builder)
        {
            return builder.UseMiddleware<SessionValidationMiddleware>();
        }
    }
}
