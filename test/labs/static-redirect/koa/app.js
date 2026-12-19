// A Koa app with a language switch that sends the visitor back to the page
// they came from, as its documentation shows ctx.redirect('back') (ctx.back
// in later releases): before 2.16.2 it took the Referer as given
// (CVE-2025-8129), and 2.16.2's check passed a protocol-relative one
// (CVE-2025-62595, fixed in 2.16.3).
const Koa = require("koa");
const app = new Koa();
app.use(async (ctx) => {
  if (ctx.path === "/lang") {
    ctx.cookies.set("lang", ctx.query.l === "fr" ? "fr" : "en");
    ctx.redirect("back", "/");
    return;
  }
  ctx.type = "html";
  ctx.body = '<html><body><a href="/lang?l=fr">Français</a> <a href="/lang?l=en">English</a></body></html>';
});
app.listen(3000);
