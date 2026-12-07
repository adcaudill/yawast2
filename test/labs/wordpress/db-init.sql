CREATE DATABASE IF NOT EXISTS wp_current;
CREATE DATABASE IF NOT EXISTS wp_old;
CREATE DATABASE IF NOT EXISTS wp_hardened;
GRANT ALL ON wp_current.* TO 'wp'@'%';
GRANT ALL ON wp_old.* TO 'wp'@'%';
GRANT ALL ON wp_hardened.* TO 'wp'@'%';
