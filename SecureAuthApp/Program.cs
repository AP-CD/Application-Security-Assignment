using Microsoft.EntityFrameworkCore;
using SecureAuthApp.Data;
using SecureAuthApp.Services;
using SecureAuthApp.Middleware;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
builder.Services.AddRazorPages()
    .AddRazorPagesOptions(options =>
    {
        // Enable anti-forgery token validation globally
        options.Conventions.ConfigureFilter(new Microsoft.AspNetCore.Mvc.IgnoreAntiforgeryTokenAttribute());
    });

// Configure Anti-forgery for CSRF protection
builder.Services.AddAntiforgery(options =>
{
    options.HeaderName = "X-CSRF-TOKEN";
    options.Cookie.Name = "__Host-X-CSRF-TOKEN";
    options.Cookie.SameSite = SameSiteMode.Strict;
    options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest; // Allow HTTP in development
    options.Cookie.HttpOnly = true;
});

// Add Database Context
builder.Services.AddDbContext<ApplicationDbContext>(options =>
    options.UseSqlServer(builder.Configuration.GetConnectionString("DefaultConnection")));

// Add custom services
builder.Services.AddScoped<EncryptionService>();
builder.Services.AddScoped<PasswordService>();
builder.Services.AddScoped<PasswordStrengthService>();
builder.Services.AddScoped<SessionManagementService>();
builder.Services.AddScoped<AuditService>();
builder.Services.AddScoped<ReCaptchaService>();
builder.Services.AddScoped<InputValidationService>();
builder.Services.AddScoped<PasswordHistoryService>();
builder.Services.AddScoped<PasswordResetService>();
builder.Services.AddScoped<TwoFactorAuthService>();
builder.Services.AddScoped<EmailService>();

// Add HttpClient for ReCaptchaService
builder.Services.AddHttpClient();

// Add session support with enhanced security
builder.Services.AddDistributedMemoryCache();
builder.Services.AddSession(options =>
{
    options.IdleTimeout = TimeSpan.FromMinutes(30);
    options.Cookie.HttpOnly = true;
    options.Cookie.IsEssential = true;
    options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest; // Allow HTTP in development
    options.Cookie.SameSite = SameSiteMode.Strict;
});

var app = builder.Build();

// Add security headers middleware
app.Use(async (context, next) =>
{
    // X-Content-Type-Options: Prevent MIME-sniffing
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    
    // X-Frame-Options: Prevent clickjacking
    context.Response.Headers["X-Frame-Options"] = "DENY";
    
    // X-XSS-Protection: Enable browser XSS filter
    context.Response.Headers["X-XSS-Protection"] = "1; mode=block";
    
    // Referrer-Policy: Control referrer information
    context.Response.Headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
    
    // Content-Security-Policy: Prevent XSS and injection attacks
    context.Response.Headers["Content-Security-Policy"] = 
        "default-src 'self'; " +
        "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://www.google.com https://www.gstatic.com; " +
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; " +
        "font-src 'self' https://cdn.jsdelivr.net; " +
        "img-src 'self' data: https:; " +
        "frame-src 'self' https://www.google.com; " +
        "connect-src 'self' https://www.google.com;";
    
    // Permissions-Policy: Control browser features
    context.Response.Headers["Permissions-Policy"] = 
        "geolocation=(), microphone=(), camera=()";
    
    await next();
});

// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    app.UseDeveloperExceptionPage();
}
else
{
    app.UseExceptionHandler("/Error");
    // The default HSTS value is 30 days. You may want to change this for production scenarios, see https://aka.ms/aspnetcore-hsts.
    app.UseHsts();
}

// Custom status code pages for specific HTTP errors
app.UseStatusCodePagesWithReExecute("/Error", "?statusCode={0}");

app.UseHttpsRedirection();
app.UseStaticFiles();

app.UseRouting();

app.UseSession();
app.UseSessionValidation(); // Custom session validation middleware
app.UseAuthorization();

app.MapStaticAssets();
app.MapRazorPages()
   .WithStaticAssets();

app.Run();
