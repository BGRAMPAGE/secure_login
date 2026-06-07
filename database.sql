CREATE DATABASE IF NOT EXISTS secure_app;

USE secure_app;

CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(30) NOT NULL,
    email VARCHAR(255) NOT NULL UNIQUE,
    password VARCHAR(255) NOT NULL,
    two_factor_secret VARCHAR(255),
    two_factor_enabled BOOLEAN DEFAULT false,
    failed_attempts INT DEFAULT 0,
    locked_until DATETIME DEFAULT NULL,
    last_login DATETIME DEFAULT NULL,
    last_login_ip VARCHAR(45) DEFAULT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- Run these if upgrading an existing database:
-- ALTER TABLE users ADD COLUMN failed_attempts INT DEFAULT 0;
-- ALTER TABLE users ADD COLUMN locked_until DATETIME DEFAULT NULL;
-- ALTER TABLE users ADD COLUMN last_login DATETIME DEFAULT NULL;
-- ALTER TABLE users ADD COLUMN last_login_ip VARCHAR(45) DEFAULT NULL;
-- ALTER TABLE users ADD COLUMN created_at DATETIME DEFAULT CURRENT_TIMESTAMP;
