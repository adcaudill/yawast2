# vulhub's Webmin image (MIT) with Webmin 1.930, which removed the backdoor,
# installed over 1.910; password changes still allowed (passwd_mode=2). Its
# new dependencies (unzip, shared-mime-info) serve modules the lab doesn't
# use, and jessie's archive is awkward, so they're skipped.
FROM vulhub/webmin:1.910
ADD https://sourceforge.net/projects/webadmin/files/webmin/1.930/webmin_1.930_all.deb/download /tmp/webmin.deb
RUN dpkg -i --force-depends /tmp/webmin.deb && rm /tmp/webmin.deb \
    && sed -i 's/passwd_mode=.*/passwd_mode=2/' /etc/webmin/miniserv.conf
