// ASP.NET Core SignalR with cookie authentication, as its documentation
// sets it up: the hub is [Authorize], and the visitor is signed in by the
// page. SignalR checks no origin for WebSockets (its CORS policy applies to
// negotiate, which a WebSocket client can skip).
//   SAFE unset: no origin check (vulnerable)
//   SAFE=1:     UseWebSockets with AllowedOrigins (the site's own: 403 otherwise)
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.SignalR;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddSignalR();
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie(o =>
{
    o.Events.OnRedirectToLogin = c => { c.Response.StatusCode = 401; return Task.CompletedTask; };
});
builder.Services.AddAuthorization();
var app = builder.Build();
var site = Environment.GetEnvironmentVariable("SITE") ?? "http://127.0.0.1:8536";
if (Environment.GetEnvironmentVariable("SAFE") == "1")
{
    var ws = new WebSocketOptions();
    ws.AllowedOrigins.Add(site);
    app.UseWebSockets(ws);
}
app.UseAuthentication();
app.UseAuthorization();
app.MapGet("/", async ctx =>
{
    if (ctx.User.Identity?.IsAuthenticated != true)
    {
        var name = "visitor-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(3)).ToLowerInvariant();
        await ctx.SignInAsync(new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim(ClaimTypes.Name, name) }, CookieAuthenticationDefaults.AuthenticationScheme)));
    }
    ctx.Response.ContentType = "text/html";
    await ctx.Response.WriteAsync("""
<!doctype html><title>Chat</title><h1>Chat</h1>
<script src="https://cdn.jsdelivr.net/npm/@microsoft/signalr@8/dist/browser/signalr.min.js"></script>
<script>
const connection = new signalR.HubConnectionBuilder().withUrl("/hubs/chat").build();
connection.on("hello", (name) => console.log("hello", name));
connection.start();
</script>
""");
});
app.MapHub<ChatHub>("/hubs/chat");
app.Run();

[Authorize]
public class ChatHub : Hub
{
    public override async Task OnConnectedAsync()
    {
        await Clients.Caller.SendAsync("hello", Context.User?.Identity?.Name);
    }
}
