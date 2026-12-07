<%-- Reads docs/guide/ + g from disk (getRealPath and java.io.File): any
     path inside the application, WEB-INF included, two directories down. --%>
<%@ page contentType="text/plain" %><%
  java.io.File f = new java.io.File(application.getRealPath("/docs/guide"), request.getParameter("g"));
  if (!f.isFile()) { response.setStatus(404); return; }
  out.print(new String(java.nio.file.Files.readAllBytes(f.toPath()), "UTF-8"));
%>
