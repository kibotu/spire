-- Separate database for PHPUnit so tests never touch dev data.
CREATE DATABASE IF NOT EXISTS spire_test;
GRANT ALL ON spire_test.* TO 'spire'@'%';