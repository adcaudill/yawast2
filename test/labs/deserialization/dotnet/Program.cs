// Two cookies: "state", a BinaryFormatter-serialized Cart, and "cart", Json.NET
// with TypeNameHandling.All ($type): both deserialize what the client sends.
using System.Runtime.Serialization.Formatters.Binary;
using System.Text;
using Newtonsoft.Json;

var app = WebApplication.Create(args);
var typed = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };

string Page(string title, string owner) =>
    $"<html><body><h1>{title}</h1><p>Cart of {System.Net.WebUtility.HtmlEncode(owner)}</p><a href='/json'>json</a></body></html>";

app.MapGet("/", (HttpContext ctx) => {
    var cart = new Cart { Owner = "alice", Items = new List<string> { "widget" } };
    if (ctx.Request.Cookies.TryGetValue("state", out var raw)) {
        try {
#pragma warning disable SYSLIB0011
            cart = (Cart)new BinaryFormatter().Deserialize(new MemoryStream(Convert.FromBase64String(raw)));
#pragma warning restore SYSLIB0011
        } catch { return Results.Content("Something went wrong", "text/plain", null, 500); }
    } else {
        var ms = new MemoryStream();
#pragma warning disable SYSLIB0011
        new BinaryFormatter().Serialize(ms, cart);
#pragma warning restore SYSLIB0011
        ctx.Response.Cookies.Append("state", Convert.ToBase64String(ms.ToArray()));
    }
    return Results.Content(Page("Cart", cart.Owner), "text/html");
});

app.MapGet("/json", (HttpContext ctx) => {
    var cart = new Cart { Owner = "alice", Items = new List<string> { "widget" } };
    if (ctx.Request.Cookies.TryGetValue("cart", out var raw)) {
        try {
            cart = (Cart)JsonConvert.DeserializeObject(Encoding.UTF8.GetString(Convert.FromBase64String(raw)), typed);
        } catch { return Results.Content("Something went wrong", "text/plain", null, 500); }
    } else {
        ctx.Response.Cookies.Append("cart", Convert.ToBase64String(Encoding.UTF8.GetBytes(JsonConvert.SerializeObject(cart, typed))),
            new CookieOptions { Path = "/json" });
    }
    return Results.Content(Page("Cart (JSON)", cart.Owner), "text/html");
});

app.Run("http://0.0.0.0:8000");

[Serializable]
public class Cart {
    public string Owner { get; set; }
    public List<string> Items { get; set; }
}
