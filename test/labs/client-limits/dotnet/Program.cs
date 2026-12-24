// ASP.NET Core MVC: [Range] and [StringLength] write data-val attributes
// for the browser's validation, and fill ModelState on the server. With
// VULNERABLE=1 the action forgets to look at ModelState.IsValid.
using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Mvc;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllersWithViews();
var app = builder.Build();
app.MapControllerRoute("default", "{controller=Orders}/{action=Index}");
app.Run();

public class Order
{
    [Required, StringLength(40, MinimumLength = 3)] public string Customer { get; set; } = "";
    [Range(1, 25)] public int Boxes { get; set; } = 1;
    [Required, RegularExpression(@"[A-Z]{2}\d{4}")] public string Reference { get; set; } = "";
}

public class OrdersController : Controller
{
    static readonly List<Order> Kept = new();
    static readonly bool Vulnerable = Environment.GetEnvironmentVariable("VULNERABLE") == "1";
    public IActionResult Index() { lock (Kept) return View(Kept.ToList()); }
    [HttpGet] public IActionResult Create() => View(new Order());
    [HttpPost, ValidateAntiForgeryToken]
    public IActionResult Create(Order order)
    {
        if (!Vulnerable && !ModelState.IsValid) return View(order);
        lock (Kept) Kept.Add(order);
        return RedirectToAction("Index");
    }
}
