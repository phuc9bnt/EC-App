using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using BC = BCrypt.Net.BCrypt;
using EC.Api.Configurations;
using EC.Api.DTOs;
using EC.Api.Interfaces;
using EC.Api.Models;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace EC.Api.Services;

public class AuthService(IOptions<JwtSettings> jwtOptions) : IAuthService
{
    private readonly JwtSettings _jwtSettings = jwtOptions.Value;

    // In-memory user store for demonstration purposes.
    // Replace with a real database (e.g., Entity Framework Core) in production.
    private static readonly List<User> _users = [];
    private static readonly Lock _usersLock = new();
    private static int _nextId = 1;

    public Task<AuthResponse> RegisterAsync(RegisterRequest request)
    {
        lock (_usersLock)
        {
            if (_users.Exists(u => u.Email.Equals(request.Email, StringComparison.OrdinalIgnoreCase)))
                throw new InvalidOperationException("A user with this email already exists.");

            var user = new User
            {
                Id = Interlocked.Increment(ref _nextId),
                Username = request.Username,
                Email = request.Email,
                PasswordHash = BC.HashPassword(request.Password),
            };

            _users.Add(user);

            var (token, expiresAt) = GenerateToken(user);
            return Task.FromResult(new AuthResponse(token, user.Username, user.Email, user.Role, expiresAt));
        }
    }

    public Task<AuthResponse> LoginAsync(LoginRequest request)
    {
        User? user;
        lock (_usersLock)
        {
            user = _users.Find(u => u.Email.Equals(request.Email, StringComparison.OrdinalIgnoreCase));
        }

        if (user is null || !BC.Verify(request.Password, user.PasswordHash))
            throw new UnauthorizedAccessException("Invalid email or password.");

        var (token, expiresAt) = GenerateToken(user);
        return Task.FromResult(new AuthResponse(token, user.Username, user.Email, user.Role, expiresAt));
    }

    private (string Token, DateTime ExpiresAt) GenerateToken(User user)
    {
        var expiresAt = DateTime.UtcNow.AddMinutes(_jwtSettings.ExpirationMinutes);

        var claims = new[]
        {
            new Claim(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
            new Claim(JwtRegisteredClaimNames.Email, user.Email),
            new Claim(JwtRegisteredClaimNames.UniqueName, user.Username),
            new Claim(ClaimTypes.Role, user.Role),
            new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
        };

        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_jwtSettings.SecretKey));
        var credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

        var tokenDescriptor = new JwtSecurityToken(
            issuer: _jwtSettings.Issuer,
            audience: _jwtSettings.Audience,
            claims: claims,
            expires: expiresAt,
            signingCredentials: credentials
        );

        var token = new JwtSecurityTokenHandler().WriteToken(tokenDescriptor);
        return (token, expiresAt);
    }
}
