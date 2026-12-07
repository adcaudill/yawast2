<%-- Reads files/ + s only when the canonical path stays inside files/. --%>
<%@ page contentType="text/plain" %><%
  java.io.File dir = new java.io.File(application.getRealPath("/files")).getCanonicalFile();
  java.io.File f = new java.io.File(dir, request.getParameter("s")).getCanonicalFile();
  if (!f.toPath().startsWith(dir.toPath()) || !f.isFile()) { response.setStatus(404); return; }
  out.print(new String(java.nio.file.Files.readAllBytes(f.toPath()), "UTF-8"));
%>
