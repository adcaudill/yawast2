<%@ page contentType="text/html; charset=UTF-8" session="true" %>
<html><body><h1>Catalog</h1><ul>
<li><a href="<%= response.encodeURL("item.jsp?id=1") %>">Blue Widget</a></li>
<li><a href="<%= response.encodeURL("item.jsp?id=2") %>">Red Widget</a></li>
</ul></body></html>
