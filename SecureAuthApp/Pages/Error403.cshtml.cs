using Microsoft.AspNetCore.Mvc.RazorPages;

namespace SecureAuthApp.Pages
{
    public class Error403Model : PageModel
    {
        public string? ResourcePath { get; set; }
        public string? RequiredPermission { get; set; }

        public void OnGet(string? resource = null)
        {
            ResourcePath = resource ?? Request.Path.Value;
            RequiredPermission = "authenticated user access";
        }
    }
}
