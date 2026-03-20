using EC.Api.Configurations;
using EC.Api.DTOs;
using EC.Api.Services;
using Microsoft.Extensions.Options;

namespace EC.Api.Tests;

public class AuthServiceTests
{
    private static AuthService CreateAuthService(string secretKey = "TestSecretKey1234567890_AtLeast32Chars!")
    {
        var settings = Options.Create(new JwtSettings
        {
            SecretKey = secretKey,
            Issuer = "TestIssuer",
            Audience = "TestAudience",
            ExpirationMinutes = 60,
        });
        return new AuthService(settings);
    }

    [Fact]
    public async Task Register_WithValidData_ReturnsAuthResponseWithToken()
    {
        var service = CreateAuthService();
        var request = new RegisterRequest("testuser", "test@example.com", "P@ssw0rd!");

        var response = await service.RegisterAsync(request);

        Assert.NotNull(response);
        Assert.False(string.IsNullOrWhiteSpace(response.Token));
        Assert.Equal("testuser", response.Username);
        Assert.Equal("test@example.com", response.Email);
        Assert.Equal("User", response.Role);
        Assert.True(response.ExpiresAt > DateTime.UtcNow);
    }

    [Fact]
    public async Task Register_DuplicateEmail_ThrowsInvalidOperationException()
    {
        var service = CreateAuthService();
        var request = new RegisterRequest("user1", "dup@example.com", "P@ssw0rd!");

        await service.RegisterAsync(request);

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => service.RegisterAsync(new RegisterRequest("user2", "dup@example.com", "Another1!")));
    }

    [Fact]
    public async Task Login_WithCorrectCredentials_ReturnsAuthResponse()
    {
        var service = CreateAuthService();
        await service.RegisterAsync(new RegisterRequest("loginuser", "login@example.com", "P@ssw0rd!"));

        var response = await service.LoginAsync(new LoginRequest("login@example.com", "P@ssw0rd!"));

        Assert.NotNull(response);
        Assert.False(string.IsNullOrWhiteSpace(response.Token));
        Assert.Equal("loginuser", response.Username);
    }

    [Fact]
    public async Task Login_WithWrongPassword_ThrowsUnauthorizedAccessException()
    {
        var service = CreateAuthService();
        await service.RegisterAsync(new RegisterRequest("user3", "wrong@example.com", "CorrectPassword1!"));

        await Assert.ThrowsAsync<UnauthorizedAccessException>(
            () => service.LoginAsync(new LoginRequest("wrong@example.com", "WrongPassword!")));
    }

    [Fact]
    public async Task Login_WithNonExistentEmail_ThrowsUnauthorizedAccessException()
    {
        var service = CreateAuthService();

        await Assert.ThrowsAsync<UnauthorizedAccessException>(
            () => service.LoginAsync(new LoginRequest("notfound@example.com", "SomePassword1!")));
    }
}
