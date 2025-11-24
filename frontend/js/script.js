let currentUser = null;
let userPassword = null;
let userFiles = [];
let sharedFiles = [];
let sharedByMe = [];

// Authentication functions
async function login() {
    const username = document.getElementById('login-username').value;
    const password = document.getElementById('login-password').value;
    
    if (!username || !password) {
        alert('Please enter username and password');
        return;
    }
    
    try {
        showLoading('Logging in...');
        const response = await fetch('http://localhost:5000/api/login', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            credentials: 'include',
            body: JSON.stringify({ username, password })
        });
        
        const data = await response.json();
        
        if (data.success) {
            currentUser = data.user;
            userPassword = password;
            document.cookie = `user_id=${currentUser.id}; path=/; max-age=86400`;
            localStorage.setItem('currentUser', JSON.stringify(currentUser));
            showDashboard();
        } else {
            alert('Login failed: ' + data.message);
        }
    } catch (error) {
        console.error('Login error:', error);
        alert('Login failed. Please check if the server is running.');
    } finally {
        hideLoading();
    }
}

async function register() {
    const username = document.getElementById('reg-username').value;
    const email = document.getElementById('reg-email').value;
    const password = document.getElementById('reg-password').value;
    
    if (!username || !email || !password) {
        alert('Please fill all fields');
        return;
    }
    
    try {
        showLoading('Registering with RSA key generation...');
        const response = await fetch('http://localhost:5000/api/register', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            credentials: 'include',
            body: JSON.stringify({ username, email, password })
        });
        
        const data = await response.json();
        
        if (data.success) {
            alert('Registration successful with RSA keys! Please login.');
            showLogin();
        } else {
            alert('Registration failed: ' + data.message);
        }
    } catch (error) {
        console.error('Registration error:', error);
        alert('Registration failed. Please try again.');
    } finally {
        hideLoading();
    }
}

function logout() {
    currentUser = null;
    userPassword = null;
    userFiles = [];
    sharedFiles = [];
    sharedByMe = [];
    
    document.cookie = 'user_id=; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT';
    localStorage.removeItem('currentUser');
    
    document.getElementById('login-section').style.display = 'block';
    document.getElementById('user-section').style.display = 'none';
    document.getElementById('dashboard').style.display = 'none';
    document.getElementById('login-username').value = '';
    document.getElementById('login-password').value = '';
}

function showRegister() {
    document.getElementById('login-section').style.display = 'none';
    document.getElementById('register-section').style.display = 'block';
}

function showLogin() {
    document.getElementById('register-section').style.display = 'none';
    document.getElementById('login-section').style.display = 'block';
}

function showDashboard() {
    document.getElementById('login-section').style.display = 'none';
    document.getElementById('register-section').style.display = 'none';
    document.getElementById('user-section').style.display = 'block';
    document.getElementById('dashboard').style.display = 'block';
    document.getElementById('welcome-message').textContent = `Welcome, ${currentUser.username}!`;
    
    document.getElementById('current-username').textContent = currentUser.username;
    document.getElementById('current-user-id').textContent = currentUser.id;
    
    loadUserData();
}

// Utility functions
function copyToClipboard(text) {
    navigator.clipboard.writeText(text).then(() => {
        alert('Copied to clipboard!');
    }).catch(() => {
        const textArea = document.createElement('textarea');
        textArea.value = text;
        document.body.appendChild(textArea);
        textArea.select();
        document.execCommand('copy');
        document.body.removeChild(textArea);
        alert('Copied to clipboard!');
    });
}

function getFileType(filename) {
    const ext = filename.split('.').pop().toLowerCase();
    if (['pdf'].includes(ext)) return 'PDF';
    if (['doc', 'docx'].includes(ext)) return 'Word';
    if (['jpg', 'jpeg', 'png', 'gif'].includes(ext)) return 'Image';
    return 'File';
}

// Settings functions
async function viewMyPublicKey() {
    try {
        showLoading('Getting your public key...');
        const response = await fetch(`http://localhost:5000/api/my-keys?user_id=${currentUser.id}`, {
            credentials: 'include'
        });
        const data = await response.json();
        
        if (data.success) {
            const modal = document.createElement('div');
            modal.style.cssText = `
                position: fixed;
                top: 0;
                left: 0;
                width: 100%;
                height: 100%;
                background: rgba(0,0,0,0.9);
                display: flex;
                justify-content: center;
                align-items: center;
                z-index: 10000;
            `;
            
            modal.innerHTML = `
                <div style="background: white; padding: 20px; border-radius: 10px; max-width: 600px; max-height: 80%; overflow-y: auto;">
                    <h3>Your Public RSA Key</h3>
                    <p style="color: #666; margin-bottom: 15px;">Share this with others for secure file sharing</p>
                    <div style="background: #f8f9fa; padding: 15px; border-radius: 5px; margin: 15px 0; font-family: monospace; word-break: break-all; font-size: 12px;">
                        ${data.public_key}
                    </div>
                    <div>
                        <button onclick="copyToClipboard('${data.public_key.replace(/'/g, "\\'")}')" style="padding: 8px 16px; background: #007bff; color: white; border: none; border-radius: 4px; margin-right: 10px;">Copy</button>
                        <button onclick="closeAllModals()" style="padding: 8px 16px; background: #6c757d; color: white; border: none; border-radius: 4px;">Close</button>
                    </div>
                </div>
            `;
            
            document.body.appendChild(modal);
        } else {
            alert('Failed to get public key: ' + data.message);
        }
    } catch (error) {
        alert('Error: ' + error.message);
    } finally {
        hideLoading();
    }
}

function changePassword() {
    alert('Password change functionality coming soon!');
}

// Test server connection
async function testServer() {
    try {
        const response = await fetch('http://localhost:5000/api/health');
        const data = await response.json();
        console.log('Server connected:', data);
    } catch (error) {
        console.error('Server connection failed:', error);
    }
}

testServer();

// Loading functions
function showLoading(message = 'Loading...') {
    let loadingDiv = document.getElementById('loading');
    if (!loadingDiv) {
        loadingDiv = document.createElement('div');
        loadingDiv.id = 'loading';
        loadingDiv.style.cssText = `
            position: fixed;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background: rgba(0,0,0,0.7);
            display: flex;
            justify-content: center;
            align-items: center;
            color: white;
            font-size: 18px;
            z-index: 9999;
        `;
        document.body.appendChild(loadingDiv);
    }
    loadingDiv.innerHTML = `<div>${message}</div>`;
    loadingDiv.style.display = 'flex';
}

function hideLoading() {
    const loadingDiv = document.getElementById('loading');
    if (loadingDiv) {
        loadingDiv.style.display = 'none';
    }
}

async function loadUserData() {
    showLoading('Loading your files...');
    try {
        await loadUserFiles();
        await loadSharedFiles();
        await loadSharedByMe();
        populateFileSelect();
    } catch (error) {
        console.error('Error loading user data:', error);
    } finally {
        hideLoading();
    }
}

function openTab(tabName) {
    const tabContents = document.getElementsByClassName('tab-content');
    for (let i = 0; i < tabContents.length; i++) {
        tabContents[i].classList.remove('active');
    }
    
    const tabButtons = document.getElementsByClassName('tab-button');
    for (let i = 0; i < tabButtons.length; i++) {
        tabButtons[i].classList.remove('active');
    }
    
    document.getElementById(tabName).classList.add('active');
    event.currentTarget.classList.add('active');
}

// File upload
async function uploadFile() {
    const fileInput = document.getElementById('file-input');
    const coverImageInput = document.getElementById('cover-image');
    const statusDiv = document.getElementById('upload-status');
    
    if (!fileInput.files[0] || !coverImageInput.files[0]) {
        statusDiv.innerHTML = '<div class="error">Please select both a file and a cover image</div>';
        return;
    }
    
    showLoading('Encrypting and hiding file...');
    
    const formData = new FormData();
    formData.append('file', fileInput.files[0]);
    formData.append('cover_image', coverImageInput.files[0]);
    formData.append('user_id', currentUser.id);
    
    try {
        const response = await fetch('http://localhost:5000/api/upload', {
            method: 'POST',
            credentials: 'include',
            body: formData
        });
        
        const data = await response.json();
        
        if (data.success) {
            statusDiv.innerHTML = `
                <div class="success">File uploaded and encrypted successfully!</div>
                <div style="background: #e7f3ff; padding: 15px; border-radius: 5px; margin: 15px 0;">
                    <h4 style="margin: 0 0 10px 0; color: #0066cc;">Your file is secured with:</h4>
                    <ul style="margin: 5px 0; padding-left: 20px; color: #333;">
                        <li>AES-256-GCM encryption</li>
                        <li>RSA-2048 key protection</li>
                        <li>LSB Steganography hiding</li>
                    </ul>
                </div>
            `;
            
            fileInput.value = '';
            coverImageInput.value = '';
            await loadUserData();
            openTab('my-files');
        } else {
            statusDiv.innerHTML = `<div class="error">Upload failed: ${data.message}</div>`;
        }
    } catch (error) {
        console.error('Upload error:', error);
        statusDiv.innerHTML = '<div class="error">Upload failed. Please check console for details.</div>';
    } finally {
        hideLoading();
    }
}

async function viewStegoImage(fileId, filename) {
    try {
        showLoading('Loading protected image...');
        const response = await fetch(`http://localhost:5000/api/get-stego/${fileId}?user_id=${currentUser.id}`, {
            credentials: 'include'
        });
        if (!response.ok) {
            const errorData = await response.json();
            throw new Error(errorData.message || 'Failed to load protected image');
        }
        
        const blob = await response.blob();
        const url = window.URL.createObjectURL(blob);
        
        const modal = document.createElement('div');
        modal.style.cssText = `
            position: fixed;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background: rgba(0,0,0,0.9);
            display: flex;
            flex-direction: column;
            justify-content: center;
            align-items: center;
            z-index: 10000;
        `;
        
        modal.innerHTML = `
            <div style="background: white; padding: 20px; border-radius: 10px; max-width: 90%; max-height: 90%; overflow: auto;">
                <h3>Protected Image: ${filename}</h3>
                <p style="color: #666; margin-bottom: 15px;">This image contains your hidden file using steganography</p>
                <img src="${url}" style="max-width: 100%; max-height: 400px; border: 1px solid #ddd;">
                <div style="margin-top: 15px;">
                    <button onclick="downloadStegoFile(${fileId}, '${filename}')" class="download-btn">Download</button>
                    <button onclick="this.parentElement.parentElement.parentElement.remove()" style="margin-left: 10px; padding: 8px 16px; background: #6c757d; color: white; border: none; border-radius: 4px;">Close</button>
                </div>
            </div>
        `;
        
        document.body.appendChild(modal);
        
    } catch (error) {
        alert('Error loading image: ' + error.message);
    } finally {
        hideLoading();
    }
}

async function downloadStegoFile(fileId, filename) {
    try {
        showLoading('Downloading protected image...');
        const response = await fetch(`http://localhost:5000/api/get-stego/${fileId}?user_id=${currentUser.id}`, {
            credentials: 'include'
        });
        if (!response.ok) {
            throw new Error('Failed to download');
        }
        
        const blob = await response.blob();
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `protected_${filename}.png`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        window.URL.revokeObjectURL(url);
        
    } catch (error) {
        alert('Error downloading: ' + error.message);
    } finally {
        hideLoading();
    }
}

async function loadUserFiles() {
    try {
        const response = await fetch(`http://localhost:5000/api/files?user_id=${currentUser.id}`, {
            credentials: 'include'
        });
        const data = await response.json();
        
        if (data.success) {
            userFiles = data.files || [];
            displayUserFiles();
        }
    } catch (error) {
        console.error('Error loading files:', error);
        userFiles = [];
        displayUserFiles();
    }
}

async function loadSharedFiles() {
    try {
        const response = await fetch(`http://localhost:5000/api/shared-with-me?user_id=${currentUser.id}`, {
            credentials: 'include'
        });
        const data = await response.json();
        
        if (data.success) {
            sharedFiles = data.files || [];
            displaySharedFiles();
        }
    } catch (error) {
        console.error('Error loading shared files:', error);
        sharedFiles = [];
        displaySharedFiles();
    }
}

async function loadSharedByMe() {
    try {
        const response = await fetch(`http://localhost:5000/api/shared-by-me?user_id=${currentUser.id}`, {
            credentials: 'include'
        });
        const data = await response.json();
        
        if (data.success) {
            sharedByMe = data.shared_files || [];
            displaySharedByMe();
        }
    } catch (error) {
        console.error('Error loading shared by me:', error);
        sharedByMe = [];
        displaySharedByMe();
    }
}

function displayUserFiles() {
    const filesList = document.getElementById('my-files-list');
    
    if (!userFiles || userFiles.length === 0) {
        filesList.innerHTML = '<p>No files uploaded yet.</p>';
        return;
    }
    
    filesList.innerHTML = userFiles.map(file => `
        <div class="file-item">
            <div class="file-info">
                <h3>${file.filename}</h3>
                <div class="file-meta">
                    Size: ${(file.file_size / 1024).toFixed(2)} KB | 
                    Uploaded: ${new Date(file.created_at).toLocaleDateString()}
                </div>
                <div style="margin-top: 5px; font-size: 13px; color: #28a745;">
                    Secured with RSA-2048 encryption
                </div>
            </div>
            <div class="file-actions">
                <button onclick="viewStegoImage(${file.id}, '${file.filename}')" class="view-btn">
                    View Image
                </button>
                <button onclick="downloadStegoFile(${file.id}, '${file.filename}')" class="download-btn">
                    Download Image
                </button>
                <!-- REMOVED: Extract Original button for sender -->
                <button onclick="shareFileDialog(${file.id}, '${file.filename}')" class="share-btn">
                    Share with RSA
                </button>
            </div>
        </div>
    `).join('');
}


function displaySharedFiles() {
    const filesList = document.getElementById('shared-files-list');
    
    if (!sharedFiles || sharedFiles.length === 0) {
        filesList.innerHTML = '<p>No files shared with you yet.</p>';
        return;
    }
    
    filesList.innerHTML = sharedFiles.map(file => `
        <div class="file-item">
            <div class="file-info">
                <h3>${file.filename}</h3>
                <div class="file-meta">
                    Shared by: ${file.sender_name} | 
                    Size: ${(file.file_size / 1024).toFixed(2)} KB |
                    Shared: ${new Date(file.shared_date).toLocaleDateString()}
                </div>
                <div class="shared-instructions" style="background: #2385cbff; padding: 8px; border-radius: 4px; margin-top: 8px; font-size: 12px;">
                    RSA Encrypted - Click extract to automatically decrypt
                </div>
            </div>
            <div class="file-actions">
                <button onclick="viewStegoImage(${file.id}, '${file.filename}')" class="view-btn">
                    View Image
                </button>
                <button onclick="downloadStegoFile(${file.id}, '${file.filename}')" class="download-btn">
                    Download Image
                </button>
                <button onclick="extractAsReceiver(${file.id}, '${file.filename}')" class="extract-btn">
                    Extract Original
                </button>
            </div>
        </div>
    `).join('');
}

function displaySharedByMe() {
    const sharedByMeList = document.getElementById('shared-by-me-list');
    if (!sharedByMeList) return;
    
    if (!sharedByMe || sharedByMe.length === 0) {
        sharedByMeList.innerHTML = '<p>You haven\'t shared any files yet.</p>';
        return;
    }
    
    sharedByMeList.innerHTML = sharedByMe.map(share => `
        <div class="file-item">
            <div class="file-info">
                <h3>${share.filename}</h3>
                <div class="file-meta">
                    Shared with: ${share.receiver_name} | 
                    Shared on: ${new Date(share.shared_date).toLocaleDateString()}
                </div>
                <div class="share-type" style="font-size: 12px; color: #28a745; margin-top: 5px;">
                    RSA-2048 Encrypted Sharing
                </div>
            </div>
        </div>
    `).join('');
}

// Update the receiver extraction function to use the existing endpoint
async function extractAsReceiver(fileId, filename) {
    if (!userPassword) {
        alert('Session expired. Please re-enter your password.');
        const pwd = prompt('Enter your password:');
        if (!pwd) return;
        userPassword = pwd;
    }
    
    try {
        showLoading('Downloading protected image...');
        
        // Get the stego image
        const stegoResponse = await fetch(`http://localhost:5000/api/get-stego/${fileId}?user_id=${currentUser.id}`, {
            credentials: 'include'
        });
        
        if (!stegoResponse.ok) {
            throw new Error('Failed to download protected image');
        }
        
        const stegoBlob = await stegoResponse.blob();
        
        showLoading('Extracting and decrypting file...');
        
        // Create FormData for extraction
        const formData = new FormData();
        formData.append('stego_file', stegoBlob, `stego_${filename}.png`);
        formData.append('user_id', currentUser.id);
        formData.append('password', userPassword);
        formData.append('file_id', fileId);
        
        console.log('📤 Sending extraction request...');
        
        // Use the existing endpoint that works for both senders and receivers
        const extractResponse = await fetch('http://localhost:5000/api/extract-with-password', {
            method: 'POST',
            credentials: 'include',
            body: formData
        });
        
        if (!extractResponse.ok) {
            const errorText = await extractResponse.text();
            let errorData;
            try {
                errorData = JSON.parse(errorText);
            } catch (e) {
                throw new Error(`Extraction failed: ${extractResponse.status} ${extractResponse.statusText}`);
            }
            
            if (errorData.message && errorData.message.includes('Invalid password')) {
                userPassword = null;
                alert('Invalid password. Please try again.');
                await extractAsReceiver(fileId, filename);
                return;
            }
            
            console.error('Extraction server error:', errorData);
            throw new Error(errorData.message || `Extraction failed: ${extractResponse.status}`);
        }
        
        // It's a file - download it
        const blob = await extractResponse.blob();
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        window.URL.revokeObjectURL(url);
        
        alert('✅ File extracted successfully using RSA-2048 decryption!');
        
    } catch (error) {
        console.error('❌ Receiver extraction error:', error);
        alert('Extraction failed: ' + error.message);
    } finally {
        hideLoading();
    }
}
// Share file dialog - CORRECTED VERSION
async function shareFileDialog(fileId, filename) {
    if (!userPassword) {
        alert('Session expired. Please re-enter your password.');
        const pwd = prompt('Enter your password:');
        if (!pwd) return;
        userPassword = pwd;
    }

    try {
        showLoading('Retrieving file key...');
        
        // Get the file key from server
        const keyResponse = await fetch(
            `http://localhost:5000/api/get-my-file-key/${fileId}?user_id=${currentUser.id}&password=${encodeURIComponent(userPassword)}`,
            { 
                method: 'GET',
                credentials: 'include'
            }
        );
        
        if (!keyResponse.ok) {
            const errorData = await keyResponse.json();
            if (errorData.message && errorData.message.includes('Invalid password')) {
                userPassword = null;
                alert('Invalid password. Please try again.');
                await shareFileDialog(fileId, filename);
                return;
            }
            throw new Error(errorData.message || 'Failed to retrieve file key');
        }
        
        const keyData = await keyResponse.json();
        
        if (!keyData.success) {
            throw new Error(keyData.message || 'Failed to get file key');
        }
        
        console.log('File key retrieved:', keyData.file_key);
        
        hideLoading();
        
        const modal = document.createElement('div');
        modal.id = 'share-modal';
        modal.style.cssText = `
            position: fixed;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background: rgba(0,0,0,0.9);
            display: flex;
            justify-content: center;
            align-items: center;
            z-index: 10000;
        `;
        
        modal.innerHTML = `
            <div style="background: white; padding: 25px; border-radius: 10px; max-width: 500px; width: 90%;">
                <h3 style="margin: 0 0 15px 0;">Share File: ${filename}</h3>
                
                <div style="background: #d4edda; padding: 12px; border-radius: 5px; margin: 0 0 15px 0; border-left: 4px solid #28a745;">
                    <strong>File key retrieved successfully!</strong>
                    <div style="font-size: 12px; margin-top: 5px; color: #155724;">
                        The file will be shared using RSA-2048 encryption
                    </div>
                </div>
                
                <div style="margin: 15px 0;">
                    <label style="display: block; margin-bottom: 5px; font-weight: 600;">Receiver Username:</label>
                    <input type="text" id="share-receiver-username" placeholder="Enter username" style="width: 100%; padding: 10px; border: 1px solid #ddd; border-radius: 4px; box-sizing: border-box;">
                </div>
                
                <div style="background: #e7f3ff; padding: 15px; border-radius: 5px; margin: 15px 0;">
                    <h4 style="margin: 0 0 10px 0;">How RSA Sharing Works:</h4>
                    <ol style="margin: 0; padding-left: 20px; font-size: 14px; color: #333;">
                        <li>Your file key is encrypted with receiver's public RSA key</li>
                        <li>Only the receiver can decrypt it with their private key</li>
                        <li>They can extract the file automatically using their password</li>
                        <li>No manual key exchange needed!</li>
                    </ol>
                </div>
                
                <div style="margin-top: 20px; display: flex; gap: 10px;">
                    <button onclick="performRSAShare(${fileId}, '${filename}', '${keyData.file_key.replace(/'/g, "\\'")}')" class="btn-primary" style="padding: 12px; background: #007bff; color: white; border: none; border-radius: 4px; flex: 1; font-weight: 600; cursor: pointer;">
                        Share Securely with RSA
                    </button>
                    <button onclick="closeAllModals()" style="padding: 12px 20px; background: #6c757d; color: white; border: none; border-radius: 4px; cursor: pointer;">Cancel</button>
                </div>
            </div>
        `;
        
        document.body.appendChild(modal);
        
    } catch (error) {
        hideLoading();
        console.error('Share dialog error:', error);
        alert('Failed to prepare sharing: ' + error.message);
    }
}

// Perform RSA share - CORRECTED VERSION
async function performRSAShare(fileId, filename, fileKey) {
    const receiverUsername = document.getElementById('share-receiver-username').value.trim();
    
    if (!receiverUsername) {
        alert('Please enter receiver username');
        return;
    }
    
    if (receiverUsername === currentUser.username) {
        alert('You cannot share a file with yourself.');
        return;
    }
    
    closeAllModals();
    
    try {
        showLoading('Sharing file with RSA encryption...');
        
        console.log('Sharing file with key:', fileKey);
        
        const response = await fetch('http://localhost:5000/api/share-file-rsa', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            credentials: 'include',
            body: JSON.stringify({
                file_id: fileId,
                sender_id: currentUser.id,
                receiver_username: receiverUsername,
                file_key: fileKey  // This is the base64 encoded AES key
            })
        });
        
        const data = await response.json();
        
        if (data.success) {
            alert(`File shared successfully with ${receiverUsername}!\n\nThe key has been encrypted with their RSA-2048 public key.\n\n${receiverUsername} can now extract the file automatically using their password!`);
            await loadSharedByMe();
            openTab('shared-by-me');
        } else {
            alert('Sharing failed: ' + data.message);
        }
    } catch (error) {
        console.error('Sharing error:', error);
        alert('Sharing failed. Please try again.');
    } finally {
        hideLoading();
    }
}

// Perform RSA share - FIXED: Better error handling and validation
async function performRSAShare(fileId, filename, fileKey) {
    const receiverUsername = document.getElementById('share-receiver-username').value.trim();
    
    if (!receiverUsername) {
        alert('Please enter receiver username');
        return;
    }
    
    if (receiverUsername === currentUser.username) {
        alert('You cannot share a file with yourself.');
        return;
    }
    
    closeAllModals();
    
    try {
        showLoading('Sharing file with RSA encryption...');
        const response = await fetch('http://localhost:5000/api/share-file-rsa', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            credentials: 'include',
            body: JSON.stringify({
                file_id: fileId,
                sender_id: currentUser.id,
                receiver_username: receiverUsername,
                file_key: fileKey
            })
        });
        
        const data = await response.json();
        
        if (data.success) {
            alert(`File shared successfully with ${receiverUsername}!\n\nThe key has been encrypted with their RSA-2048 public key.\n\n${receiverUsername} can now extract the file automatically using their password!`);
            await loadSharedByMe();
            openTab('shared-by-me');
        } else {
            alert('Sharing failed: ' + data.message);
        }
    } catch (error) {
        console.error('Sharing error:', error);
        alert('Sharing failed. Please try again.');
    } finally {
        hideLoading();
    }
}

function closeAllModals() {
    const modals = document.querySelectorAll('div[style*="position: fixed"]');
    modals.forEach(m => {
        if (m.id !== 'loading') {
            m.remove();
        }
    });
}

function populateFileSelect() {
    const fileSelect = document.getElementById('file-select');
    if (!fileSelect) return;
    
    fileSelect.innerHTML = '<option value="">Select a file to share</option>';
    
    if (userFiles && userFiles.length > 0) {
        userFiles.forEach(file => {
            const option = document.createElement('option');
            option.value = file.id;
            option.textContent = file.filename;
            fileSelect.appendChild(option);
        });
    }
}

// Auto-login check on page load
document.addEventListener('DOMContentLoaded', function() {
    const savedUser = localStorage.getItem('currentUser');
    if (savedUser) {
        try {
            currentUser = JSON.parse(savedUser);
            // Check if session is still valid
            fetch(`http://localhost:5000/api/health`, {
                credentials: 'include'
            })
            .then(response => response.json())
            .then(data => {
                if (data.success) {
                    showDashboard();
                } else {
                    localStorage.removeItem('currentUser');
                    currentUser = null;
                }
            })
            .catch(() => {
                localStorage.removeItem('currentUser');
                currentUser = null;
            });
        } catch (e) {
            localStorage.removeItem('currentUser');
            currentUser = null;
        }
    }
});