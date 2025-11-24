import os
import base64
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives import serialization, hmac
from cryptography.hazmat.backends import default_backend
import hashlib
import secrets

class CryptoUtils:
    """Enhanced cryptography utilities with secure key management"""
    
    # Constants
    AES_KEY_SIZE = 32  # 256 bits
    RSA_KEY_SIZE = 2048
    PBKDF2_ITERATIONS = 600000  # OWASP recommended (2023)
    SALT_SIZE = 32
    
    # ==================== AES-GCM Operations ====================
    
    @staticmethod
    def generate_aes_key():
        """Generate cryptographically secure 256-bit AES key"""
        return secrets.token_bytes(CryptoUtils.AES_KEY_SIZE)
    
    @staticmethod
    def encrypt_aes_gcm(plaintext, key, associated_data=None):
        """
        Encrypt data using AES-256-GCM with authenticated encryption
        
        Args:
            plaintext: Data to encrypt (bytes or string)
            key: 32-byte AES key
            associated_data: Optional additional authenticated data (AAD)
            
        Returns:
            nonce (12 bytes) + ciphertext + auth_tag (16 bytes)
        """
        if not isinstance(plaintext, bytes):
            plaintext = plaintext.encode('utf-8')
        
        if len(key) != CryptoUtils.AES_KEY_SIZE:
            raise ValueError(f"Key must be {CryptoUtils.AES_KEY_SIZE} bytes")
        
        # Generate random nonce (96 bits for AES-GCM)
        nonce = secrets.token_bytes(12)
        
        # Create cipher and encrypt
        aesgcm = AESGCM(key)
        ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data)
        
        # Return: nonce + ciphertext (includes auth tag)
        return nonce + ciphertext
    
    @staticmethod
    def decrypt_aes_gcm(encrypted_data, key, associated_data=None):
        """
        Decrypt AES-GCM encrypted data with integrity verification
        
        Args:
            encrypted_data: nonce + ciphertext + tag
            key: 32-byte AES key
            associated_data: Optional AAD (must match encryption)
            
        Returns:
            Decrypted plaintext (bytes)
        """
        if len(encrypted_data) < 28:  # 12 nonce + 16 tag minimum
            raise ValueError("Ciphertext too short")
        
        if len(key) != CryptoUtils.AES_KEY_SIZE:
            raise ValueError(f"Key must be {CryptoUtils.AES_KEY_SIZE} bytes")
        
        # Extract components
        nonce = encrypted_data[:12]
        ciphertext_with_tag = encrypted_data[12:]
        
        # Decrypt and verify
        aesgcm = AESGCM(key)
        try:
            plaintext = aesgcm.decrypt(nonce, ciphertext_with_tag, associated_data)
            return plaintext
        except Exception as e:
            raise ValueError(f"Decryption failed - invalid key or tampered data: {str(e)}")
    
    # ==================== RSA Operations ====================
    
    @staticmethod
    def generate_rsa_keypair(key_size=RSA_KEY_SIZE):
        """
        Generate RSA key pair for asymmetric encryption
        
        Returns:
            (private_key, public_key) tuple
        """
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
            backend=default_backend()
        )
        public_key = private_key.public_key()
        return private_key, public_key
    
    @staticmethod
    def encrypt_rsa(plaintext, public_key):
        """
        Encrypt data with RSA public key (OAEP padding)
        Max plaintext size: key_size/8 - 66 bytes (190 bytes for 2048-bit RSA)
        """
        if not isinstance(plaintext, bytes):
            plaintext = plaintext.encode('utf-8')
        
        # Check size limit
        max_size = (public_key.key_size // 8) - 66
        if len(plaintext) > max_size:
            raise ValueError(f"Plaintext too large. Max {max_size} bytes for RSA-{public_key.key_size}")
        
        ciphertext = public_key.encrypt(
            plaintext,
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return base64.b64encode(ciphertext).decode('utf-8')
    
    @staticmethod
    def decrypt_rsa(ciphertext_b64, private_key):
        """Decrypt RSA encrypted data"""
        ciphertext = base64.b64decode(ciphertext_b64)
        
        plaintext = private_key.decrypt(
            ciphertext,
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return plaintext
    
    # ==================== Key Serialization ====================
    
    @staticmethod
    def serialize_public_key(public_key):
        """Convert public key to PEM format"""
        return public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode('utf-8')
    
    @staticmethod
    def serialize_private_key(private_key, password=None):
        """
        Serialize private key to PEM (optionally encrypted)
        
        Args:
            private_key: RSA private key
            password: Optional password to encrypt the key (bytes or string)
        """
        if password:
            if isinstance(password, str):
                password = password.encode('utf-8')
            encryption = serialization.BestAvailableEncryption(password)
        else:
            encryption = serialization.NoEncryption()
        
        return private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption
        ).decode('utf-8')
    
    @staticmethod
    def deserialize_public_key(public_key_pem):
        """Load public key from PEM string"""
        return serialization.load_pem_public_key(
            public_key_pem.encode('utf-8'),
            backend=default_backend()
        )
    
    @staticmethod
    def deserialize_private_key(private_key_pem, password=None):
        """Load private key from PEM string"""
        if password and isinstance(password, str):
            password = password.encode('utf-8')
        
        return serialization.load_pem_private_key(
            private_key_pem.encode('utf-8'),
            password=password,
            backend=default_backend()
        )
    
    # ==================== Key Derivation (PBKDF2) ====================
    
    @staticmethod
    def derive_key_from_password(password, salt=None, iterations=PBKDF2_ITERATIONS):
        """
        Derive encryption key from password using PBKDF2
        
        Args:
            password: User password (string or bytes)
            salt: Optional salt (32 bytes). Generated if None
            iterations: PBKDF2 iterations (default: 600000)
            
        Returns:
            (derived_key, salt) tuple
        """
        if isinstance(password, str):
            password = password.encode('utf-8')
        
        if salt is None:
            salt = secrets.token_bytes(CryptoUtils.SALT_SIZE)
        
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=CryptoUtils.AES_KEY_SIZE,
            salt=salt,
            iterations=iterations,
            backend=default_backend()
        )
        
        derived_key = kdf.derive(password)
        return derived_key, salt
    
    @staticmethod
    def encrypt_private_key_with_password(private_key_pem, password):
        """
        Encrypt RSA private key using password-derived key
        
        Returns:
            base64(salt + encrypted_key)
        """
        # Derive key from password
        derived_key, salt = CryptoUtils.derive_key_from_password(password)
        
        # Encrypt private key
        encrypted_key = CryptoUtils.encrypt_aes_gcm(
            private_key_pem.encode('utf-8'),
            derived_key
        )
        
        # Return: salt + encrypted_key (base64 encoded)
        return base64.b64encode(salt + encrypted_key).decode('utf-8')
    
    @staticmethod
    def decrypt_private_key_with_password(encrypted_key_b64, password):
        """
        Decrypt RSA private key using password
        
        Returns:
            private_key_pem (string)
        """
        # Decode
        encrypted_data = base64.b64decode(encrypted_key_b64)
        
        # Extract salt (first 32 bytes)
        salt = encrypted_data[:CryptoUtils.SALT_SIZE]
        encrypted_key = encrypted_data[CryptoUtils.SALT_SIZE:]
        
        # Derive key from password with same salt
        derived_key, _ = CryptoUtils.derive_key_from_password(password, salt)
        
        # Decrypt
        private_key_pem = CryptoUtils.decrypt_aes_gcm(encrypted_key, derived_key)
        return private_key_pem.decode('utf-8')
    
    # ==================== Password Hashing (PBKDF2) ====================
    
    @staticmethod
    def hash_password(password):
        """
        Hash password using PBKDF2-SHA256 with random salt
        
        Returns:
            base64(salt + hash) suitable for database storage
        """
        if isinstance(password, str):
            password = password.encode('utf-8')
        
        salt = secrets.token_bytes(CryptoUtils.SALT_SIZE)
        
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=CryptoUtils.PBKDF2_ITERATIONS,
            backend=default_backend()
        )
        
        password_hash = kdf.derive(password)
        
        # Return: base64(salt + hash)
        return base64.b64encode(salt + password_hash).decode('utf-8')
    
    @staticmethod
    def verify_password(password, stored_hash):
        """Verify password against stored hash"""
        if isinstance(password, str):
            password = password.encode('utf-8')
        
        # Decode stored hash
        stored_data = base64.b64decode(stored_hash)
        salt = stored_data[:CryptoUtils.SALT_SIZE]
        stored_password_hash = stored_data[CryptoUtils.SALT_SIZE:]
        
        # Derive hash from provided password
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=CryptoUtils.PBKDF2_ITERATIONS,
            backend=default_backend()
        )
        
        try:
            kdf.verify(password, stored_password_hash)
            return True
        except Exception:
            return False
    
    # ==================== Digital Signatures ====================
    
    @staticmethod
    def sign_data(data, private_key):
        """Create digital signature for data integrity"""
        if not isinstance(data, bytes):
            data = data.encode('utf-8')
        
        signature = private_key.sign(
            data,
            asym_padding.PSS(
                mgf=asym_padding.MGF1(hashes.SHA256()),
                salt_length=asym_padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return base64.b64encode(signature).decode('utf-8')
    
    @staticmethod
    def verify_signature(data, signature_b64, public_key):
        """Verify digital signature"""
        if not isinstance(data, bytes):
            data = data.encode('utf-8')
        
        signature = base64.b64decode(signature_b64)
        
        try:
            public_key.verify(
                signature,
                data,
                asym_padding.PSS(
                    mgf=asym_padding.MGF1(hashes.SHA256()),
                    salt_length=asym_padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True
        except Exception:
            return False
    
    # ==================== HMAC for Integrity ====================
    
    @staticmethod
    def generate_hmac(data, key):
        """Generate HMAC-SHA256 for data integrity"""
        if not isinstance(data, bytes):
            data = data.encode('utf-8')
        
        h = hmac.HMAC(key, hashes.SHA256(), backend=default_backend())
        h.update(data)
        return base64.b64encode(h.finalize()).decode('utf-8')
    
    @staticmethod
    def verify_hmac(data, hmac_b64, key):
        """Verify HMAC"""
        if not isinstance(data, bytes):
            data = data.encode('utf-8')
        
        stored_hmac = base64.b64decode(hmac_b64)
        
        h = hmac.HMAC(key, hashes.SHA256(), backend=default_backend())
        h.update(data)
        
        try:
            h.verify(stored_hmac)
            return True
        except Exception:
            return False
    
    # ==================== File Hash ====================
    
    @staticmethod
    def hash_file(file_data):
        """Generate SHA-256 hash of file"""
        if not isinstance(file_data, bytes):
            file_data = file_data.encode('utf-8')
        return hashlib.sha256(file_data).hexdigest()
    
    # ==================== Secure Random ====================
    
    @staticmethod
    def generate_token(length=32):
        """Generate cryptographically secure random token"""
        return secrets.token_urlsafe(length)