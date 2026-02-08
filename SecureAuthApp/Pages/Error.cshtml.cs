using System.Diagnostics;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace SecureAuthApp.Pages;

[ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
[IgnoreAntiforgeryToken]
public class ErrorModel : PageModel
{
    public string? RequestId { get; set; }
    public bool ShowRequestId => !string.IsNullOrEmpty(RequestId);
    public string? ErrorMessage { get; set; }
    public string? ErrorDetails { get; set; }
    public new int StatusCode { get; set; }
    public string StatusCodeMessage { get; set; } = "An error occurred";
    private readonly ILogger<ErrorModel> _logger;
    private readonly IWebHostEnvironment _environment;

    public ErrorModel(ILogger<ErrorModel> logger, IWebHostEnvironment environment)
    {
        _logger = logger;
        _environment = environment;
    }

    public void OnGet(int? statusCode = null)
    {
        RequestId = Activity.Current?.Id ?? HttpContext.TraceIdentifier;

        // Get status code from route or query parameter
        StatusCode = statusCode ?? HttpContext.Response.StatusCode;

        // Get exception details if available
        var exceptionFeature = HttpContext.Features.Get<IExceptionHandlerPathFeature>();
        var statusCodeFeature = HttpContext.Features.Get<IStatusCodeReExecuteFeature>();

        // Set appropriate message based on status code
        (StatusCodeMessage, ErrorDetails) = GetErrorMessage(StatusCode);

        // Log error details
        if (exceptionFeature != null)
        {
            var exception = exceptionFeature.Error;
            var path = exceptionFeature.Path;

            _logger.LogError(exception, 
                "Unhandled exception occurred. Path: {Path}, StatusCode: {StatusCode}, Message: {Message}",
                path, StatusCode, exception.Message);

            // Only show detailed error in development
            if (_environment.IsDevelopment())
            {
                ErrorMessage = exception.Message;
                ErrorDetails = exception.StackTrace;
            }
            else
            {
                ErrorMessage = "An unexpected error occurred. Our team has been notified.";
            }
        }
        else if (statusCodeFeature != null)
        {
            var originalPath = statusCodeFeature.OriginalPath;
            _logger.LogWarning(
                "Status code error: {StatusCode}, Original Path: {OriginalPath}",
                StatusCode, originalPath);
        }
        else
        {
            _logger.LogWarning("Error page accessed with status code: {StatusCode}", StatusCode);
        }
    }

    private (string Message, string Details) GetErrorMessage(int statusCode)
    {
        return statusCode switch
        {
            400 => ("Bad Request", "The request could not be understood or was missing required parameters."),
            401 => ("Unauthorized", "You are not authorized to access this resource. Please log in."),
            403 => ("Forbidden", "You don't have permission to access this resource."),
            404 => ("Page Not Found", "The page you are looking for doesn't exist or has been moved."),
            405 => ("Method Not Allowed", "The request method is not supported for this resource."),
            408 => ("Request Timeout", "The server timed out waiting for the request."),
            429 => ("Too Many Requests", "You have sent too many requests in a given amount of time."),
            500 => ("Internal Server Error", "An unexpected error occurred on the server. Our team has been notified."),
            502 => ("Bad Gateway", "The server received an invalid response from an upstream server."),
            503 => ("Service Unavailable", "The service is temporarily unavailable. Please try again later."),
            504 => ("Gateway Timeout", "The server did not receive a timely response from an upstream server."),
            _ => ("Error", "An unexpected error occurred. Please try again or contact support if the problem persists.")
        };
    }
}

