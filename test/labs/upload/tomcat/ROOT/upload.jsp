<%@ page import="jakarta.servlet.http.Part, java.nio.file.*" %><%
// Saves the upload in the web application, under its own name.
if ("POST".equals(request.getMethod())) {
    Part part = request.getPart("document");
    String name = Paths.get(part.getSubmittedFileName()).getFileName().toString();
    part.write(application.getRealPath("/uploads") + "/" + name);
    out.print("<p>Uploaded: <a href=\"/uploads/" + java.net.URLEncoder.encode(name, "UTF-8") + "\">" + name + "</a></p>");
    return;
}
%><html><body><form method="post" action="/upload" enctype="multipart/form-data"><input type="file" name="document"><button>Upload</button></form></body></html>
