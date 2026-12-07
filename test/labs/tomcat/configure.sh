#!/bin/sh
# Sets up a lab variant of Tomcat (see compose.yaml and README.md).
set -eu
V=$1
cd /usr/local/tomcat
# Images since 2019 ship the bundled applications in webapps.dist.
dist() { [ -d webapps.dist/$1 ] && { rm -rf webapps/$1; cp -r webapps.dist/$1 webapps/; }; true; }
writable() { # the DefaultServlet accepts PUT and DELETE
  sed -i 's|<servlet-class>org.apache.catalina.servlets.DefaultServlet</servlet-class>|&<init-param><param-name>readonly</param-name><param-value>false</param-value></init-param>|' conf/web.xml
}
consoles() { # Manager and Host Manager, reachable from anywhere
  dist manager; dist host-manager
  for a in manager host-manager; do
    printf '<Context antiResourceLocking="false" privileged="true"/>\n' > webapps/$a/META-INF/context.xml
  done
}
users() { # name:password pairs, each with every console role
  { echo '<?xml version="1.0" encoding="UTF-8"?><tomcat-users xmlns="http://tomcat.apache.org/xml" version="1.0">'
    for up in "$@"; do
      echo "  <user username=\"${up%%:*}\" password=\"${up#*:}\" roles=\"manager-gui,admin-gui\"/>"
    done
    echo '</tomcat-users>'; } > conf/tomcat-users.xml
}
nopartial() { # the DefaultServlet refuses PUT with Content-Range
  sed -i 's|<servlet-class>org.apache.catalina.servlets.DefaultServlet</servlet-class>|&<init-param><param-name>allowPartialPut</param-name><param-value>false</param-value></init-param>|' conf/web.xml
}
persistent() { # sessions stored as files in each context's work directory
  sed -i 's|</Context>|<Manager className="org.apache.catalina.session.PersistentManager"><Store className="org.apache.catalina.session.FileStore"/></Manager></Context>|' conf/context.xml
}
sessionapp() { # a page that uses the session, as most applications' do
  rm -rf webapps/ROOT && mkdir -p webapps/ROOT
  printf '<%%@ page contentType="text/html" %%><html><body><h1>Shop</h1><p>Items in your cart: <%%= session.getAttribute("items") == null ? 0 : session.getAttribute("items") %%></p></body></html>' > webapps/ROOT/index.jsp
}
strong() { head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

case $V in
current)
  dist ROOT; dist docs ;;
put-vuln|put-fixed)
  writable ;;
managers)
  dist ROOT; dist docs; consoles
  users tomcat:s3cret                      # the documented example
  sed -i '/<param-name>listings<\/param-name>/{n;s/false/true/}' conf/web.xml
  mkdir -p webapps/ROOT/files && echo "lab" > webapps/ROOT/files/notes.txt
  # linked from the welcome page, so the directory is found
  sed -i 's|</body>|<p><a href="/files/notes.txt">notes</a></p></body>|' webapps/ROOT/index.jsp
  cp /tmp/struts2-showcase.war webapps/ ;;
managers-strong)
  dist ROOT; consoles
  # admin is a name the scan guesses: it must still sign in afterwards
  # (Tomcat's LockOutRealm locks a user after five failures).
  pw=$(strong); echo "$pw" > /lab-admin-password
  users "admin:$pw" "tomcat:$(strong)" ;;
session-put)          # CVE-2025-24813: writes, partial PUT, file sessions
  writable; persistent; sessionapp ;;
session-readonly)     # file sessions, writes off (the default)
  persistent; sessionapp ;;
session-nopartial)    # writes and file sessions, partial PUT off
  writable; nopartial; persistent; sessionapp ;;
put-memory-sessions)  # writes and partial PUT, sessions in memory (the default)
  writable; sessionapp ;;
hardened)
  mkdir -p webapps/ROOT && printf '<html><body><h1>Hello</h1><a href="hello.jsp">hello</a></body></html>' > webapps/ROOT/index.html
  printf '<%%@ page contentType="text/html" %%><html><body>Hello, it is <%%= new java.util.Date() %%></body></html>' > webapps/ROOT/hello.jsp
  sed -i 's|</Host>|<Valve className="org.apache.catalina.valves.ErrorReportValve" showReport="false" showServerInfo="false"/></Host>|' conf/server.xml ;;
*) echo "unknown variant $V"; exit 1 ;;
esac
rm -f /tmp/struts2-showcase.war
