# Secure Authentication Application

A secure membership registration and login system built with **ASP.NET Core Razor Pages**.

## Features

### ✅ Registration System
- **First Name** & **Last Name** - Required text fields
- **Gender** - Dropdown selection (Male, Female, Other, Prefer not to say)
- **NRIC** - Encrypted using AES-256 encryption with format validation (e.g., S1234567A)
- **Email Address** - Unique constraint enforced at database level
- **Password** - Minimum 8 characters with complexity requirements:
  - At least one uppercase letter
  - At least one lowercase letter
  - At least one number
  - At least one special character
- **Confirm Password** - Must match password field
- **Date of Birth** - Date picker input
- **Resume Upload** - Accepts .pdf, .docx, .jpg, .jpeg, and .png files
- **Who Am I** - Text area allowing all special characters (max 1000 chars)

### ✅ Login System
- Email and password authentication
- Session-based authentication
- Remember me option
- Password verification using PBKDF2 hashing

### ✅ Security Features
- **NRIC Encryption**: Uses AES-256 encryption with unique IV per record
- **Password Hashing**: PBKDF2 with 100,000 iterations and SHA-256
- **Email Uniqueness**: Database-level unique constraint prevents duplicate registrations
- **File Upload Validation**: .pdf, .docx, .jpg, .jpeg, and .png files accepted for resumes
- **CSRF Protection**: Built-in anti-forgery token validation
- **Session Management**: Secure session handling with HttpOnly cookies

## Technology Stack

- **Framework**: ASP.NET Core 9.0 (Razor Pages)
- **Database**: SQL Server (LocalDB)
- **ORM**: Entity Framework Core 9.0
- **Encryption**: AES-256
- **Password Hashing**: PBKDF2-HMAC-SHA256

## Project Structure

```
SecureAuthApp/
├── Data/
│   └── ApplicationDbContext.cs       # Database context
├── Models/
│   └── Member.cs                     # Member entity model
├── ViewModels/
│   ├── RegisterViewModel.cs          # Registration form model
│   └── LoginViewModel.cs             # Login form model
├── Services/
│   ├── EncryptionService.cs          # NRIC encryption/decryption
│   └── PasswordService.cs            # Password hashing/verification
├── Pages/
│   ├── Account/
│   │   ├── Register.cshtml           # Registration page
│   │   ├── Register.cshtml.cs        # Registration logic
│   │   ├── Login.cshtml              # Login page
│   │   ├── Login.cshtml.cs           # Login logic
│   │   └── Logout.cshtml             # Logout endpoint
│   └── Index.cshtml                  # Home page
├── wwwroot/
│   └── uploads/
│       └── resumes/                  # Resume storage folder
├── Migrations/                        # Database migrations
├── appsettings.json                   # Configuration
└── Program.cs                         # Application startup
```

## Setup Instructions

### Prerequisites
- [.NET 9.0 SDK](https://dotnet.microsoft.com/download/dotnet/9.0)
- SQL Server LocalDB (included with Visual Studio)

### Installation

1. **Navigate to project directory**:
   ```powershell
   cd "c:\Users\aaron\OneDrive\Desktop\Application Security Assignment\SecureAuthApp"
   ```

2. **Restore dependencies** (if needed):
   ```powershell
   dotnet restore
   ```

3. **Database is already created**, but if you need to recreate it:
   ```powershell
   dotnet ef database drop
   dotnet ef database update
   ```

4. **Run the application**:
   ```powershell
   dotnet run
   ```

5. **Open your browser** and navigate to:
   - `https://localhost:5001` (or the URL shown in the terminal)

## Usage

### Register a New Account
1. Click **"Register"** on the home page
2. Fill in all required fields:
   - First Name, Last Name
   - Gender (select from dropdown)
   - NRIC (format: S1234567A)
   - Email (must be unique)
   - Password (min 8 chars with complexity requirements)
   - Confirm Password
   - Date of Birth
   - Resume (optional, .pdf, .docx, .jpg, .jpeg, or .png)
   - Who Am I (optional)
3. Click **"Register"**
4. If successful, you'll be redirected to login

### Login
1. Click **"Login"** on the home page
2. Enter your email and password
3. Optionally check "Remember Me"
4. Click **"Login"**
5. You'll be redirected to the home page with a welcome message

### Duplicate Email Prevention
If you try to register with an email that already exists, you'll receive an error message:
> "An account with this email already exists. Please use a different email or login."

## Configuration

### Database Connection
Edit `appsettings.json` to change the database connection:
```json
"ConnectionStrings": {
  "DefaultConnection": "Server=(localdb)\\mssqllocaldb;Database=SecureAuthDb;Trusted_Connection=True;MultipleActiveResultSets=true"
}
```

### Encryption Key
⚠️ **Important**: In production, use a secure key and store it in Azure Key Vault or environment variables:
```json
"Encryption": {
  "Key": "YourSecretEncryptionKey123456"
}
```

## Database Schema

### Members Table
| Column | Type | Description |
|--------|------|-------------|
| Id | int | Primary key (auto-increment) |
| FirstName | nvarchar(50) | Member's first name |
| LastName | nvarchar(50) | Member's last name |
| Gender | nvarchar(20) | Gender selection |
| EncryptedNRIC | nvarchar(500) | AES-256 encrypted NRIC |
| Email | nvarchar(100) | Unique email address |
| Password | nvarchar(255) | PBKDF2 hashed password |
| DateOfBirth | datetime2 | Date of birth |
| ResumePath | nvarchar(255) | File path to uploaded resume |
| WhoAmI | nvarchar(max) | Personal description |
| RegistrationDate | datetime2 | Account creation timestamp |

**Indexes**:
- Unique index on `Email` column

## Security Considerations

### NRIC Encryption
- Uses AES-256 encryption in CBC mode
- Each encryption includes a unique Initialization Vector (IV)
- IV is prepended to the ciphertext for decryption
- 256-bit key derived from configuration

### Password Security
- Never stored in plain text
- Hashed using PBKDF2 with:
  - 100,000 iterations
  - HMAC-SHA256 PRF
  - 128-bit salt (unique per password)
  - 256-bit derived key
- Salt is stored alongside the hash

### File Upload Security
- File extension validation (.pdf, .docx, .jpg, .jpeg, .png)
- Files stored with unique GUID filenames
- Stored outside of web-accessible directories (in wwwroot/uploads)

## Development Notes

### Adding More Features
- To view/edit member profiles, create new pages under `Pages/Account/`
- To add email verification, integrate an email service like SendGrid
- To add two-factor authentication, use Microsoft.AspNetCore.Identity

### Database Migrations
When modifying the `Member` model:
```powershell
dotnet ef migrations add YourMigrationName
dotnet ef database update
```

## Troubleshooting

### Database Connection Issues
- Ensure SQL Server LocalDB is installed
- Try: `sqllocaldb start mssqllocaldb`

### Migration Issues
- Delete the Migrations folder
- Delete the database: `dotnet ef database drop`
- Recreate: `dotnet ef migrations add InitialCreate`
- Update: `dotnet ef database update`

### File Upload Issues
- Ensure `wwwroot/uploads/resumes` directory has write permissions
- Check file size limits in `web.config` or `appsettings.json`

## License
This project is for educational purposes (Application Security Assignment).

## Author
Created for Application Security Assignment
Date: February 7, 2026
