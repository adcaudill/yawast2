FROM php:8.3-apache
RUN apt-get update && apt-get install -y --no-install-recommends msmtp-mta && rm -rf /var/lib/apt/lists/*
RUN printf 'account default\nhost mail\nport 1025\nfrom site@lab.test\nauth off\ntls off\n' > /etc/msmtprc \
 && echo 'sendmail_path = "/usr/bin/msmtp -t"' > /usr/local/etc/php/conf.d/mail.ini
COPY *.php /var/www/html/
