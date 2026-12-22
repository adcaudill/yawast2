CREATE DATABASE bookstack; CREATE DATABASE wordpress; CREATE DATABASE joomla; CREATE DATABASE flarum; CREATE DATABASE nextcloud;
CREATE USER 'lab'@'%' IDENTIFIED BY 'lab-only-db';
GRANT ALL ON bookstack.* TO 'lab'@'%'; GRANT ALL ON wordpress.* TO 'lab'@'%'; GRANT ALL ON joomla.* TO 'lab'@'%'; GRANT ALL ON flarum.* TO 'lab'@'%'; GRANT ALL ON nextcloud.* TO 'lab'@'%';
