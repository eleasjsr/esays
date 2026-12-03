-- Easy School Sys - MySQL / MariaDB Database Schema
-- Import this file via phpMyAdmin OR run install.php in your browser.

SET NAMES utf8mb4;
SET time_zone = '+06:00';

CREATE TABLE IF NOT EXISTS `ess_store` (
  `store_key` VARCHAR(100) NOT NULL,
  `store_value` LONGTEXT NOT NULL,
  `updated_by` VARCHAR(120) DEFAULT NULL,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`store_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `ess_users` (
  `id` VARCHAR(80) NOT NULL,
  `username` VARCHAR(100) NOT NULL,
  `email` VARCHAR(160) NOT NULL,
  `full_name` VARCHAR(160) NOT NULL,
  `role` VARCHAR(60) NOT NULL DEFAULT 'Admin',
  `avatar_url` TEXT DEFAULT NULL,
  `password_hash` VARCHAR(255) NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_ess_users_username` (`username`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
