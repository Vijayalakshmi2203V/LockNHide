from flask import Flask, request, jsonify, send_file, session
from flask_cors import CORS
import os
import base64
import io
import traceback
from datetime import datetime, timedelta
from crypto_utils import CryptoUtils
from stego_utils import SteganographyUtils
from database import Database

app = Flask(__name__)
CORS(app, supports_credentials=True)

# Configuration
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', os.urandom(32).hex())
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024  # 50MB
app.config['SESSION_COOKIE_SECURE'] = True
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=24)

# Initialize database
try:
    db = Database()
    print("✅ Database initialized successfully")
except Exception as e:
    print(f"❌ Database initialization failed: {e}")
    db = None

# File upload configuration
UPLOAD_FOLDER = 'uploads'
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

ALLOWED_EXTENSIONS = {
    'images': ['png', 'jpg', 'jpeg', 'gif', 'bmp'],
    'documents': ['pdf', 'doc', 'docx', 'txt', 'ppt', 'pptx', 'xls', 'xlsx'],
    'audio': ['mp3', 'wav', 'ogg', 'm4a'],
    'video': ['mp4', 'avi', 'mov', 'mkv', 'webm'],
    'archives': ['zip', 'rar', '7z']
}

def allowed_file(filename):
    if not filename or '.' not in filename:
        return False
    ext = filename.rsplit('.', 1)[1].lower()
    return ext in [ext for extensions in ALLOWED_EXTENSIONS.values() for ext in extensions]

# ==================== AUTHENTICATION ====================

@app.route('/api/register', methods=['POST'])
def register():
    """Register user with secure password hashing and RSA key generation"""
    try:
        data = request.json
        username = data.get('username')
        email = data.get('email')
        password = data.get('password')
        
        if not all([username, email, password]):
            return jsonify({'success': False, 'message': 'All fields are required'}), 400
        
        if len(password) < 8:
            return jsonify({'success': False, 'message': 'Password must be at least 8 characters'}), 400
        
        # Check if username or email exists
        check_query = "SELECT id FROM users WHERE username = %s OR email = %s"
        existing_user = db.execute_query(check_query, (username, email), fetch_one=True)
        if existing_user:
            return jsonify({'success': False, 'message': 'Username or email already exists'}), 400
        
        print(f"Registering user: {username}")
        
        # Generate RSA keypair
        private_key, public_key = CryptoUtils.generate_rsa_keypair()
        public_key_pem = CryptoUtils.serialize_public_key(public_key)
        private_key_pem = CryptoUtils.serialize_private_key(private_key)
        
        print("✅ RSA keys generated")
        
        # Encrypt private key with user password
        encrypted_private_key = CryptoUtils.encrypt_private_key_with_password(
            private_key_pem, 
            password
        )
        
        print("✅ Private key encrypted with password")
        
        # Hash password securely using PBKDF2
        password_hash = CryptoUtils.hash_password(password)
        
        print("✅ Password hashed with PBKDF2")
        
        # Insert user into database
        query = """
        INSERT INTO users (username, email, password_hash, public_key, private_key_encrypted)
        VALUES (%s, %s, %s, %s, %s)
        """
        user_id = db.execute_query(query, (
            username, 
            email, 
            password_hash, 
            public_key_pem, 
            encrypted_private_key
        ))
        
        if user_id:
            print(f"✅ User registered successfully with ID: {user_id}")
            return jsonify({
                'success': True, 
                'message': 'User registered successfully with RSA-2048 keys',
                'user_id': user_id
            })
        else:
            return jsonify({'success': False, 'message': 'Registration failed'}), 500
            
    except Exception as e:
        print(f"❌ Registration error: {str(e)}")
        traceback.print_exc()
        return jsonify({'success': False, 'message': f'Registration failed: {str(e)}'}), 500

@app.route('/api/login', methods=['POST'])
def login():
    """Secure login with PBKDF2 password verification"""
    try:
        data = request.json
        username = data.get('username')
        password = data.get('password')
        
        if not username or not password:
            return jsonify({'success': False, 'message': 'Username and password required'}), 400
        
        # Get user from database
        query = "SELECT id, username, email, password_hash FROM users WHERE username = %s"
        user = db.execute_query(query, (username,), fetch_one=True)
        
        if not user:
            return jsonify({'success': False, 'message': 'Invalid credentials'}), 401
        
        # Verify password using PBKDF2
        if not CryptoUtils.verify_password(password, user['password_hash']):
            return jsonify({'success': False, 'message': 'Invalid credentials'}), 401
        
        # Create session
        session['user_id'] = user['id']
        session['username'] = user['username']
        session.permanent = True
        
        return jsonify({
            'success': True,
            'message': 'Login successful',
            'user': {
                'id': user['id'],
                'username': user['username'],
                'email': user['email']
            }
        })
        
    except Exception as e:
        print(f"❌ Login error: {str(e)}")
        traceback.print_exc()
        return jsonify({'success': False, 'message': f'Login failed: {str(e)}'}), 500

@app.route('/api/logout', methods=['POST'])
def logout():
    """Logout and clear session"""
    session.clear()
    return jsonify({'success': True, 'message': 'Logged out successfully'})

# ==================== FILE UPLOAD ====================

@app.route('/api/upload', methods=['POST'])
def upload_file():
    """Upload file with AES-GCM encryption + steganography"""
    try:
        print("=== SECURE UPLOAD PROCESS STARTED ===")
        
        if 'file' not in request.files or 'cover_image' not in request.files:
            return jsonify({'success': False, 'message': 'Missing file or cover image'}), 400
        
        file = request.files['file']
        cover_image = request.files['cover_image']
        user_id = request.form.get('user_id')
        
        if not user_id:
            return jsonify({'success': False, 'message': 'User ID required'}), 400
        
        if file.filename == '' or cover_image.filename == '':
            return jsonify({'success': False, 'message': 'No file selected'}), 400
        
        if not allowed_file(file.filename):
            return jsonify({'success': False, 'message': 'File type not allowed'}), 400
        
        # Read file data
        file_data = file.read()
        cover_image_data = cover_image.read()
        
        print(f"File: {file.filename} ({len(file_data)} bytes)")
        print(f"Cover: {cover_image.filename} ({len(cover_image_data)} bytes)")
        
        # Check steganography capacity
        capacity = SteganographyUtils.calculate_image_capacity(cover_image_data)
        required_capacity = len(file_data) + 28  # AES-GCM overhead
        
        if required_capacity > capacity:
            return jsonify({
                'success': False,
                'message': f'Cover image too small. Need {required_capacity} bytes, have {capacity}'
            }), 400
        
        # Generate AES key and encrypt file
        aes_key = CryptoUtils.generate_aes_key()
        print("✅ Generated 256-bit AES key")
        
        # Add associated data for authenticated encryption
        associated_data = f"{user_id}:{file.filename}".encode('utf-8')
        encrypted_file = CryptoUtils.encrypt_aes_gcm(file_data, aes_key, associated_data)
        print(f"✅ File encrypted with AES-256-GCM ({len(encrypted_file)} bytes)")
        
        # Embed in cover image
        stego_image = SteganographyUtils.embed_data_in_image(cover_image_data, encrypted_file)
        print("✅ Data embedded in cover image using LSB steganography")
        
        # Generate file hash for integrity
        file_hash = CryptoUtils.hash_file(file_data)
        
        # Save stego file
        stego_filename = f"stego_{file_hash}.png"
        stego_path = os.path.join(UPLOAD_FOLDER, stego_filename)
        with open(stego_path, 'wb') as f:
            f.write(stego_image)
        
        # Get user's public key to encrypt AES key
        user_query = "SELECT public_key FROM users WHERE id = %s"
        user_data = db.execute_query(user_query, (user_id,), fetch_one=True)
        
        if not user_data or not user_data['public_key']:
            return jsonify({'success': False, 'message': 'User RSA keys not found'}), 404
        
        # Encrypt AES key with user's RSA public key
        public_key = CryptoUtils.deserialize_public_key(user_data['public_key'])
        encrypted_aes_key = CryptoUtils.encrypt_rsa(aes_key, public_key)
        print("✅ AES key encrypted with RSA-2048 public key")
        
        # Store file record
        file_query = """
        INSERT INTO files (filename, file_hash, encrypted_metadata, file_size, owner_id, stego_media_type)
        VALUES (%s, %s, %s, %s, %s, %s)
        """
        file_id = db.execute_query(file_query, (
            file.filename,
            file_hash,
            '{}',
            len(file_data),
            user_id,
            'image'
        ))
        
        # Store encrypted AES key
        key_query = """
        INSERT INTO file_keys (file_id, owner_id, encrypted_aes_key)
        VALUES (%s, %s, %s)
        """
        db.execute_query(key_query, (file_id, user_id, encrypted_aes_key))
        
        print(f"✅ File record created with ID: {file_id}")
        print("=== SECURE UPLOAD COMPLETED ===")
        
        return jsonify({
            'success': True,
            'file_id': file_id,
            'aes_key': base64.b64encode(aes_key).decode(),
            'stego_filename': stego_filename,
            'message': 'File securely uploaded with AES-256-GCM + RSA-2048 encryption!'
        })
        
    except Exception as e:
        print(f"❌ Upload error: {str(e)}")
        traceback.print_exc()
        return jsonify({'success': False, 'message': f'Upload failed: {str(e)}'}), 500

# ==================== FILE EXTRACTION ====================

@app.route('/api/get-stego/<file_id>', methods=['GET'])
def get_stego_file(file_id):
    """Download protected stego image"""
    try:
        user_id = request.args.get('user_id')
        
        if not user_id:
            return jsonify({'success': False, 'message': 'User ID required'}), 400
        
        # Verify access
        query = """
        SELECT f.* FROM files f 
        LEFT JOIN file_shares fs ON f.id = fs.file_id 
        WHERE f.id = %s AND (f.owner_id = %s OR fs.receiver_id = %s)
        """
        file_info = db.execute_query(query, (file_id, user_id, user_id), fetch_one=True)
        
        if not file_info:
            return jsonify({'success': False, 'message': 'File not found or access denied'}), 404
        
        stego_filename = f"stego_{file_info['file_hash']}.png"
        stego_path = os.path.join(UPLOAD_FOLDER, stego_filename)
        
        if not os.path.exists(stego_path):
            return jsonify({'success': False, 'message': 'File not found on server'}), 404
        
        return send_file(
            stego_path,
            as_attachment=True,
            download_name=f"protected_{file_info['filename']}.png"
        )
        
    except Exception as e:
        print(f"❌ Get stego error: {str(e)}")
        traceback.print_exc()
        return jsonify({'success': False, 'message': f'Failed: {str(e)}'}), 500

@app.route('/api/extract-with-password', methods=['POST'])
def extract_with_password():
    """Extract file using user password to decrypt private key - WORKS FOR BOTH SENDERS AND RECEIVERS"""
    try:
        if 'stego_file' not in request.files:
            return jsonify({'success': False, 'message': 'Missing stego file'}), 400

        stego_file = request.files['stego_file']
        user_id = request.form.get('user_id')
        password = request.form.get('password')
        file_id = request.form.get('file_id')

        if not all([user_id, password, file_id]):
            return jsonify({'success': False, 'message': 'Missing required parameters'}), 400

        print("=== SECURE EXTRACTION STARTED ===")

        # Get user's encrypted private key
        user_query = "SELECT private_key_encrypted FROM users WHERE id = %s"
        user_data = db.execute_query(user_query, (user_id,), fetch_one=True)

        if not user_data:
            return jsonify({'success': False, 'message': 'User not found'}), 404

        # Decrypt user's private key with password
        try:
            private_key_pem = CryptoUtils.decrypt_private_key_with_password(
                user_data['private_key_encrypted'],
                password
            )
            private_key = CryptoUtils.deserialize_private_key(private_key_pem)
            print("✅ Private key decrypted with password")
        except Exception as e:
            print(f"❌ Private key decryption failed: {str(e)}")
            return jsonify({'success': False, 'message': 'Invalid password'}), 401

        # Try to get AES key as owner first
        key_query = "SELECT encrypted_aes_key FROM file_keys WHERE file_id = %s AND owner_id = %s"
        key_data = db.execute_query(key_query, (file_id, user_id), fetch_one=True)

        # If not owner, try as receiver
        if not key_data:
            share_query = """
            SELECT fs.encrypted_session_key, f.filename, f.owner_id
            FROM file_shares fs
            JOIN files f ON fs.file_id = f.id
            WHERE fs.file_id = %s AND fs.receiver_id = %s
            """
            share_info = db.execute_query(share_query, (file_id, user_id), fetch_one=True)
            
            if not share_info:
                return jsonify({'success': False, 'message': 'File not found or access denied'}), 404
            
            # Decrypt AES key from file_shares
            aes_key = CryptoUtils.decrypt_rsa(share_info['encrypted_session_key'], private_key)
            original_filename = share_info['filename']
            owner_id = share_info['owner_id']
            print("✅ AES key decrypted from file_shares (receiver)")
        else:
            # Decrypt AES key as owner
            aes_key = CryptoUtils.decrypt_rsa(key_data['encrypted_aes_key'], private_key)
            
            # Get original filename
            file_query = "SELECT filename, owner_id FROM files WHERE id = %s"
            file_info = db.execute_query(file_query, (file_id,), fetch_one=True)
            if not file_info:
                return jsonify({'success': False, 'message': 'File not found'}), 404
            original_filename = file_info['filename']
            owner_id = file_info['owner_id']
            print("✅ AES key decrypted from file_keys (owner)")

        # Read stego file
        stego_data = stego_file.read()

        # Extract encrypted data
        encrypted_data = SteganographyUtils.extract_data_from_image(stego_data)
        print(f"✅ Data extracted from stego image ({len(encrypted_data)} bytes)")

        # Prepare associated data for authentication
        associated_data = f"{owner_id}:{original_filename}".encode('utf-8')

        # Decrypt file data
        decrypted_data = CryptoUtils.decrypt_aes_gcm(encrypted_data, aes_key, associated_data)
        print(f"✅ File decrypted ({len(decrypted_data)} bytes)")

        print("=== SECURE EXTRACTION COMPLETED ===")

        return send_file(
            io.BytesIO(decrypted_data),
            as_attachment=True,
            download_name=original_filename
        )

    except Exception as e:
        print(f"❌ Extraction error: {str(e)}")
        traceback.print_exc()
        return jsonify({'success': False, 'message': f'Extraction failed: {str(e)}'}), 400

@app.route('/api/extract-original', methods=['POST'])
def extract_original_file():
    """Extract file with provided AES key - CORRECTED VERSION"""
    try:
        print("=== EXTRACTION WITH PROVIDED KEY STARTED ===")
        
        if 'stego_file' not in request.files:
            return jsonify({'success': False, 'message': 'Missing stego file'}), 400
        
        if not request.form.get('aes_key'):
            return jsonify({'success': False, 'message': 'Missing AES key'}), 400
        
        stego_file = request.files['stego_file']
        aes_key_b64 = request.form.get('aes_key')
        original_filename = request.form.get('original_filename', 'extracted_file')
        user_id = request.form.get('user_id', '')
        
        print(f"Extracting file: {original_filename}")
        print(f"AES key length: {len(aes_key_b64)} chars")
        print(f"User ID: {user_id}")
        
        # Read stego file
        stego_data = stego_file.read()
        print(f"Stego file size: {len(stego_data)} bytes")
        
        # Extract encrypted data from stego image
        try:
            encrypted_data = SteganographyUtils.extract_data_from_image(stego_data)
            print(f"✅ Extracted encrypted data: {len(encrypted_data)} bytes")
        except Exception as e:
            print(f"❌ Steganography extraction failed: {str(e)}")
            return jsonify({'success': False, 'message': f'Failed to extract data from image: {str(e)}'}), 400
        
        # Decode AES key
        try:
            aes_key = base64.b64decode(aes_key_b64)
            print(f"✅ AES key decoded: {len(aes_key)} bytes")
        except Exception as e:
            print(f"❌ AES key decoding failed: {str(e)}")
            return jsonify({'success': False, 'message': f'Invalid AES key format: {str(e)}'}), 400
        
        # Prepare associated data for authentication (must match encryption)
        associated_data = None
        if user_id and original_filename:
            associated_data = f"{user_id}:{original_filename}".encode('utf-8')
            print(f"Using associated data: {associated_data}")
        
        # Decrypt file data
        try:
            decrypted_data = CryptoUtils.decrypt_aes_gcm(encrypted_data, aes_key, associated_data)
            print(f"✅ File decrypted successfully: {len(decrypted_data)} bytes")
        except Exception as e:
            print(f"❌ Decryption failed: {str(e)}")
            # Try without associated data (for backward compatibility)
            try:
                print("🔄 Retrying without associated data...")
                decrypted_data = CryptoUtils.decrypt_aes_gcm(encrypted_data, aes_key, None)
                print(f"✅ File decrypted without associated data: {len(decrypted_data)} bytes")
            except Exception as e2:
                print(f"❌ Decryption without associated data also failed: {str(e2)}")
                return jsonify({
                    'success': False, 
                    'message': f'Decryption failed - invalid key or tampered data. Tried with and without authentication.'
                }), 400
        
        print("=== EXTRACTION WITH KEY COMPLETED ===")
        
        # Return the decrypted file
        return send_file(
            io.BytesIO(decrypted_data),
            as_attachment=True,
            download_name=original_filename,
            mimetype='application/octet-stream'
        )
        
    except Exception as e:
        print(f"❌ Extraction error: {str(e)}")
        traceback.print_exc()
        return jsonify({'success': False, 'message': f'Extraction failed: {str(e)}'}), 500

# ==================== KEY MANAGEMENT ====================

@app.route('/api/get-my-file-key/<file_id>', methods=['GET'])
def get_my_file_key(file_id):
    """Get decrypted file key for file owner (requires password) - CORRECTED VERSION"""
    try:
        user_id = request.args.get('user_id')
        password = request.args.get('password')
        
        if not user_id or not password:
            return jsonify({'success': False, 'message': 'User ID and password required'}), 400
        
        print(f"Getting file key for file {file_id}, user {user_id}")
        
        # Verify file ownership
        ownership_query = "SELECT owner_id, filename FROM files WHERE id = %s"
        file_info = db.execute_query(ownership_query, (file_id,), fetch_one=True)
        
        if not file_info or file_info['owner_id'] != int(user_id):
            return jsonify({'success': False, 'message': 'Access denied or file not found'}), 403
        
        print(f"File ownership verified: {file_info['filename']}")
        
        # Get user's encrypted private key
        user_query = "SELECT private_key_encrypted FROM users WHERE id = %s"
        user_data = db.execute_query(user_query, (user_id,), fetch_one=True)
        
        if not user_data:
            return jsonify({'success': False, 'message': 'User not found'}), 404
        
        # Decrypt private key with password
        try:
            private_key_pem = CryptoUtils.decrypt_private_key_with_password(
                user_data['private_key_encrypted'],
                password
            )
            private_key = CryptoUtils.deserialize_private_key(private_key_pem)
            print("✅ Private key decrypted with password")
        except Exception as e:
            print(f"❌ Private key decryption failed: {str(e)}")
            return jsonify({'success': False, 'message': 'Invalid password'}), 401
        
        # Get encrypted AES key from database
        key_query = "SELECT encrypted_aes_key FROM file_keys WHERE file_id = %s AND owner_id = %s"
        key_data = db.execute_query(key_query, (file_id, user_id), fetch_one=True)
        
        if not key_data:
            return jsonify({'success': False, 'message': 'File key not found'}), 404
        
        # Decrypt AES key with user's private key
        try:
            aes_key = CryptoUtils.decrypt_rsa(key_data['encrypted_aes_key'], private_key)
            file_key_str = base64.b64encode(aes_key).decode('utf-8')
            print(f"✅ AES key decrypted successfully: {len(aes_key)} bytes")
            
            return jsonify({
                'success': True,
                'file_key': file_key_str,
                'filename': file_info['filename'],
                'message': 'File key retrieved successfully'
            })
        except Exception as e:
            print(f"❌ AES key decryption failed: {str(e)}")
            return jsonify({'success': False, 'message': f'Key decryption failed: {str(e)}'}), 400
        
    except Exception as e:
        print(f"❌ Get my file key error: {str(e)}")
        traceback.print_exc()
        return jsonify({'success': False, 'message': f'Failed to get file key: {str(e)}'}), 500

@app.route('/api/get-shared-file-key/<file_id>', methods=['GET'])
def get_shared_file_key(file_id):
    """Get decrypted file key for shared files - CORRECTED VERSION"""
    try:
        user_id = request.args.get('user_id')
        password = request.args.get('password')
        
        if not user_id or not password:
            return jsonify({'success': False, 'message': 'User ID and password required'}), 400
        
        print(f"Getting shared file key for file {file_id}, user {user_id}")
        
        # Get user's encrypted private key
        user_query = "SELECT private_key_encrypted FROM users WHERE id = %s"
        user_data = db.execute_query(user_query, (user_id,), fetch_one=True)
        
        if not user_data:
            return jsonify({'success': False, 'message': 'User not found'}), 404
        
        # Decrypt private key with password
        try:
            private_key_pem = CryptoUtils.decrypt_private_key_with_password(
                user_data['private_key_encrypted'],
                password
            )
            private_key = CryptoUtils.deserialize_private_key(private_key_pem)
            print("✅ Private key decrypted with password")
        except Exception as e:
            print(f"❌ Private key decryption failed: {str(e)}")
            return jsonify({'success': False, 'message': 'Invalid password'}), 401
        
        # Get encrypted session key from file_shares table
        share_query = """
        SELECT fs.encrypted_session_key, f.filename, u.username as sender_name
        FROM file_shares fs
        JOIN files f ON fs.file_id = f.id
        JOIN users u ON fs.sender_id = u.id
        WHERE fs.file_id = %s AND fs.receiver_id = %s
        """
        share_info = db.execute_query(share_query, (file_id, user_id), fetch_one=True)
        
        if not share_info:
            return jsonify({'success': False, 'message': 'Shared file not found or access denied'}), 404
        
        print(f"Found shared file: {share_info['filename']} from {share_info['sender_name']}")
        
        # Decrypt session key with private key
        try:
            decrypted_key = CryptoUtils.decrypt_rsa(share_info['encrypted_session_key'], private_key)
            file_key_str = base64.b64encode(decrypted_key).decode('utf-8')
            print(f"✅ AES key decrypted successfully: {len(decrypted_key)} bytes")
            
            return jsonify({
                'success': True,
                'file_key': file_key_str,
                'filename': share_info['filename'],
                'sender_name': share_info['sender_name'],
                'message': 'Key decrypted successfully with RSA'
            })
        except Exception as e:
            print(f"❌ RSA decryption failed: {str(e)}")
            return jsonify({'success': False, 'message': f'Key decryption failed: {str(e)}'}), 400
        
    except Exception as e:
        print(f"❌ Get shared key error: {str(e)}")
        traceback.print_exc()
        return jsonify({'success': False, 'message': f'Failed: {str(e)}'}), 500

@app.route('/api/my-keys', methods=['GET'])
def get_my_keys():
    """Get user's public key"""
    try:
        user_id = request.args.get('user_id')
        
        if not user_id:
            return jsonify({'success': False, 'message': 'User ID required'}), 400
        
        query = "SELECT public_key FROM users WHERE id = %s"
        user_data = db.execute_query(query, (user_id,), fetch_one=True)
        
        if not user_data:
            return jsonify({'success': False, 'message': 'User not found'}), 404
        
        return jsonify({
            'success': True,
            'public_key': user_data['public_key'],
            'message': 'Your public RSA key'
        })
        
    except Exception as e:
        print(f"❌ Get keys error: {str(e)}")
        traceback.print_exc()
        return jsonify({'success': False, 'message': f'Failed: {str(e)}'}), 500

# ==================== FILE LISTING ====================

@app.route('/api/files', methods=['GET'])
def get_user_files():
    """Get user's files"""
    try:
        user_id = request.args.get('user_id')
        
        if not user_id:
            return jsonify({'success': False, 'message': 'User ID required'}), 400
        
        query = """
        SELECT id, filename, file_hash, file_size, stego_media_type, created_at
        FROM files 
        WHERE owner_id = %s
        ORDER BY created_at DESC
        """
        files = db.execute_query(query, (user_id,), fetch=True)
        
        return jsonify({'success': True, 'files': files or []})
        
    except Exception as e:
        print(f"❌ Get files error: {str(e)}")
        traceback.print_exc()
        return jsonify({'success': False, 'message': f'Failed: {str(e)}'}), 500

@app.route('/api/shared-with-me', methods=['GET'])
def get_shared_files():
    """Get files shared with user"""
    try:
        user_id = request.args.get('user_id')
        
        if not user_id:
            return jsonify({'success': False, 'message': 'User ID required'}), 400
        
        query = """
        SELECT f.id, f.filename, f.file_size, f.stego_media_type, f.created_at,
               u.username as sender_name, fs.created_at as shared_date
        FROM file_shares fs
        JOIN files f ON fs.file_id = f.id
        JOIN users u ON fs.sender_id = u.id
        WHERE fs.receiver_id = %s
        ORDER BY fs.created_at DESC
        """
        shared_files = db.execute_query(query, (user_id,), fetch=True)
        
        return jsonify({'success': True, 'files': shared_files or []})
        
    except Exception as e:
        print(f"❌ Get shared files error: {str(e)}")
        traceback.print_exc()
        return jsonify({'success': False, 'message': f'Failed: {str(e)}'}), 500

@app.route('/api/shared-by-me', methods=['GET'])
def get_shared_by_me():
    """Get files shared by user"""
    try:
        user_id = request.args.get('user_id')
        
        if not user_id:
            return jsonify({'success': False, 'message': 'User ID required'}), 400
        
        query = """
        SELECT f.id, f.filename, f.file_size, f.created_at, 
               u.username as receiver_name, fs.created_at as shared_date
        FROM file_shares fs
        JOIN files f ON fs.file_id = f.id
        JOIN users u ON fs.receiver_id = u.id
        WHERE fs.sender_id = %s
        ORDER BY fs.created_at DESC
        """
        shared_files = db.execute_query(query, (user_id,), fetch=True)
        
        return jsonify({'success': True, 'shared_files': shared_files or []})
        
    except Exception as e:
        print(f"❌ Get shared by me error: {str(e)}")
        traceback.print_exc()
        return jsonify({'success': False, 'message': f'Failed: {str(e)}'}), 500

# ==================== FILE SHARING ====================

@app.route('/api/share-file-rsa', methods=['POST'])
def share_file_rsa():
    """Share file using RSA encryption for key exchange - CORRECTED VERSION"""
    try:
        print("=== RSA FILE SHARING STARTED ===")
        data = request.json
        file_id = data.get('file_id')
        sender_id = data.get('sender_id')
        receiver_username = data.get('receiver_username')
        file_key_b64 = data.get('file_key')  # This should be base64 encoded AES key
        
        print(f"Sharing file {file_id} from {sender_id} to {receiver_username}")
        
        if not all([file_id, sender_id, receiver_username, file_key_b64]):
            return jsonify({'success': False, 'message': 'Missing required fields'}), 400
        
        # Verify ownership
        ownership_query = "SELECT owner_id, filename FROM files WHERE id = %s"
        file_info = db.execute_query(ownership_query, (file_id,), fetch_one=True)
        
        if not file_info or file_info['owner_id'] != int(sender_id):
            return jsonify({'success': False, 'message': 'Access denied'}), 403
        
        # Get receiver's public key
        receiver_query = "SELECT id, public_key FROM users WHERE username = %s"
        receiver = db.execute_query(receiver_query, (receiver_username,), fetch_one=True)
        
        if not receiver:
            return jsonify({'success': False, 'message': 'Receiver not found'}), 404
        
        if not receiver['public_key']:
            return jsonify({'success': False, 'message': 'Receiver has no RSA public key'}), 400
        
        receiver_id = receiver['id']
        receiver_public_key = CryptoUtils.deserialize_public_key(receiver['public_key'])
        
        # Check for existing share
        existing_query = "SELECT id FROM file_shares WHERE file_id = %s AND receiver_id = %s"
        if db.execute_query(existing_query, (file_id, receiver_id), fetch_one=True):
            return jsonify({'success': False, 'message': 'File already shared with this user'}), 400
        
        # Decode the base64 AES key and encrypt with receiver's public key
        try:
            aes_key_bytes = base64.b64decode(file_key_b64)
            print(f"Original AES key length: {len(aes_key_bytes)} bytes")
            
            # Encrypt with receiver's RSA public key
            encrypted_aes_key = CryptoUtils.encrypt_rsa(aes_key_bytes, receiver_public_key)
            print("✅ AES key encrypted with receiver's RSA public key")
            
        except Exception as e:
            print(f"❌ Key encryption failed: {str(e)}")
            return jsonify({'success': False, 'message': f'Key encryption failed: {str(e)}'}), 400
        
        # Create file share record
        share_query = """
        INSERT INTO file_shares (file_id, sender_id, receiver_id, encrypted_session_key)
        VALUES (%s, %s, %s, %s)
        """
        share_id = db.execute_query(share_query, (file_id, sender_id, receiver_id, encrypted_aes_key))
        
        if share_id:
            print(f"✅ File share created with ID: {share_id}")
            return jsonify({
                'success': True,
                'message': f'File "{file_info["filename"]}" shared securely with {receiver_username} using RSA-2048 encryption!',
                'share_id': share_id
            })
        else:
            return jsonify({'success': False, 'message': 'Sharing failed'}), 500
            
    except Exception as e:
        print(f"❌ RSA sharing error: {str(e)}")
        traceback.print_exc()
        return jsonify({'success': False, 'message': f'Sharing failed: {str(e)}'}), 500

# ==================== DEBUG ENDPOINTS ====================

@app.route('/api/debug-extraction', methods=['POST'])
def debug_extraction():
    """Debug endpoint to test extraction flow"""
    try:
        print("=== DEBUG EXTRACTION ===")
        print("Form data:", dict(request.form))
        print("Files:", list(request.files.keys()))
        
        if 'stego_file' in request.files:
            stego_file = request.files['stego_file']
            stego_data = stego_file.read()
            print(f"Stego file: {stego_file.filename}, {len(stego_data)} bytes")
            stego_file.seek(0)  # Reset file pointer
            
        if 'aes_key' in request.form:
            aes_key = request.form.get('aes_key')
            print(f"AES key length: {len(aes_key)}")
            try:
                key_bytes = base64.b64decode(aes_key)
                print(f"AES key bytes: {len(key_bytes)}")
            except Exception as e:
                print(f"AES key decode error: {e}")
        
        return jsonify({
            'success': True,
            'message': 'Debug info logged',
            'form_keys': list(request.form.keys()),
            'file_keys': list(request.files.keys())
        })
        
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/debug-db', methods=['GET'])
def debug_db():
    """Debug database state"""
    try:
        user_id = request.args.get('user_id')
        
        if not user_id:
            return jsonify({'success': False, 'message': 'User ID required'}), 400
        
        # Get user info
        user_query = "SELECT id, username, public_key FROM users WHERE id = %s"
        user_info = db.execute_query(user_query, (user_id,), fetch_one=True)
        
        # Get user's files
        files_query = "SELECT id, filename, owner_id FROM files WHERE owner_id = %s"
        user_files = db.execute_query(files_query, (user_id,), fetch=True)
        
        # Get file keys
        file_keys = []
        if user_files:
            for file in user_files:
                key_query = "SELECT file_id, LENGTH(encrypted_aes_key) as key_length FROM file_keys WHERE file_id = %s"
                key_info = db.execute_query(key_query, (file['id'],), fetch_one=True)
                if key_info:
                    file_keys.append(key_info)
        
        # Get shared files
        shared_query = """
        SELECT fs.file_id, f.filename, u.username as receiver_name 
        FROM file_shares fs 
        JOIN files f ON fs.file_id = f.id 
        JOIN users u ON fs.receiver_id = u.id 
        WHERE fs.sender_id = %s
        """
        shared_files = db.execute_query(shared_query, (user_id,), fetch=True)
        
        return jsonify({
            'success': True,
            'user': user_info,
            'files': user_files,
            'file_keys': file_keys,
            'shared_files': shared_files
        })
        
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

# ==================== HEALTH CHECK ====================

@app.route('/api/health', methods=['GET'])
def health_check():
    return jsonify({
        'success': True,
        'message': 'Secure server running',
        'database': 'connected' if db else 'disconnected'
    })

# ==================== ERROR HANDLERS ====================

@app.errorhandler(404)
def not_found(error):
    return jsonify({'success': False, 'message': 'Endpoint not found'}), 404

@app.errorhandler(500)
def internal_error(error):
    return jsonify({'success': False, 'message': 'Internal server error'}), 500

if __name__ == '__main__':
    print("\n" + "="*60)
    print("🔒 SECURE FILE SHARING SERVER")
    print("="*60)
    print("Security Features:")
    print("  ✅ AES-256-GCM for file encryption")
    print("  ✅ RSA-2048 for key exchange")
    print("  ✅ PBKDF2-SHA256 for password hashing")
    print("  ✅ LSB Steganography for data hiding")
    print("="*60)
    print("Debug Endpoints:")
    print("  GET  /api/debug-db?user_id=<id> - Check database state")
    print("  POST /api/debug-extraction - Test extraction flow")
    print("="*60 + "\n")
    
    # Test steganography
    if SteganographyUtils.test_steganography():
        print("✅ Steganography test passed!")
        print(f"📁 Upload folder: {os.path.abspath(UPLOAD_FOLDER)}\n")
        app.run(debug=True, port=5000, host='0.0.0.0')
    else:
        print("❌ Steganography test failed!")