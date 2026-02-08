using Microsoft.AspNetCore.Mvc.RazorPages;

namespace SecureAuthApp.Pages
{
    public class Error404Model : PageModel
    {
        public string? OriginalPath { get; set; }

        public void OnGet()
        {
            OriginalPath = Request.Path.Value;
        }
    }
}
