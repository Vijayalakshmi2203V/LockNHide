CREATE DATABASE secure_file_sharing;
USE secure_file_sharing;

-- Users table
CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(255) UNIQUE NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    public_key TEXT NOT NULL,
    private_key_encrypted TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Files table
CREATE TABLE files (
    id INT AUTO_INCREMENT PRIMARY KEY,
    filename VARCHAR(255) NOT NULL,
    file_hash VARCHAR(64) NOT NULL,
    encrypted_metadata TEXT NOT NULL,
    file_size BIGINT NOT NULL,
    owner_id INT NOT NULL,
    stego_media_type ENUM('image', 'audio') NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (owner_id) REFERENCES users(id)
);

-- File shares table
CREATE TABLE file_shares (
    id INT AUTO_INCREMENT PRIMARY KEY,
    file_id INT NOT NULL,
    sender_id INT NOT NULL,
    receiver_id INT NOT NULL,
    encrypted_session_key TEXT NOT NULL,
    access_expiry TIMESTAMP NULL,
    download_count INT DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (file_id) REFERENCES files(id),
    FOREIGN KEY (sender_id) REFERENCES users(id),
    FOREIGN KEY (receiver_id) REFERENCES users(id)
);

-- Access logs table
CREATE TABLE access_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    file_id INT NOT NULL,
    action VARCHAR(50) NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (file_id) REFERENCES files(id)
);

-- Add these columns to your users table if they don't exist
ALTER TABLE users ADD COLUMN rsa_public_key TEXT;
ALTER TABLE users ADD COLUMN rsa_private_key_encrypted TEXT;

-- Create a table for shared keys
CREATE TABLE IF NOT EXISTS shared_keys (
    id INT AUTO_INCREMENT PRIMARY KEY,
    file_id INT NOT NULL,
    sender_id INT NOT NULL,
    receiver_id INT NOT NULL,
    encrypted_file_key TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (file_id) REFERENCES files(id),
    FOREIGN KEY (sender_id) REFERENCES users(id),
    FOREIGN KEY (receiver_id) REFERENCES users(id)
);

-- Add this table for automatic key management
CREATE TABLE IF NOT EXISTS file_keys (
    id INT AUTO_INCREMENT PRIMARY KEY,
    file_id INT NOT NULL,
    owner_id INT NOT NULL,
    encrypted_aes_key TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (file_id) REFERENCES files(id) ON DELETE CASCADE,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE KEY unique_file_owner (file_id, owner_id)
);

-- Add key versioning to users table
ALTER TABLE users 
ADD COLUMN key_version INT DEFAULT 1,
ADD COLUMN keys_created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP;