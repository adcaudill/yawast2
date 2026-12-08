<%@ Page Language="C#" %>
<script runat="server">
  void Page_Load(object sender, EventArgs e) {
    if (!IsPostBack) { ViewState["greeting"] = "Hello"; Name.Text = "alice"; }
  }
  void Save(object sender, EventArgs e) { Result.Text = "Saved " + Server.HtmlEncode(Name.Text); }
</script>
<html><body>
<h1>Profile</h1>
<form runat="server">
  <asp:TextBox id="Name" runat="server" />
  <asp:Button id="SaveButton" Text="Save" OnClick="Save" runat="server" />
  <asp:Label id="Result" runat="server" />
</form>
</body></html>
