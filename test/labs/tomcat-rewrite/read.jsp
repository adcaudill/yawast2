<%-- The application's own traversal: any path under the application,
     WEB-INF included, plain "../" or encoded. Not CVE-2025-55752. --%>
<%@ page contentType="text/plain" %><%
  java.io.InputStream in = application.getResourceAsStream("/files/" + request.getParameter("f"));
  if (in == null) { response.setStatus(404); return; }
  out.print(new String(in.readAllBytes(), "UTF-8"));
%>
