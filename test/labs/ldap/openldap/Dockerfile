FROM alpine:3.20
RUN apk add --no-cache openldap openldap-back-mdb openldap-clients openldap-overlay-memberof
COPY slapd.conf /etc/openldap/slapd.conf
COPY seed.ldif /seed.ldif
RUN mkdir -p /var/lib/openldap/data /run/openldap \
 && slapadd -f /etc/openldap/slapd.conf -l /seed.ldif \
 && chown -R ldap:ldap /var/lib/openldap /run/openldap
EXPOSE 389
CMD ["slapd", "-d", "0", "-u", "ldap", "-g", "ldap", "-f", "/etc/openldap/slapd.conf", "-h", "ldap:///"]
