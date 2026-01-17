from flask import Flask, render_template_string, request, jsonify, send_file
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend
import os
import base64
from datetime import datetime
import io

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['KEYS_FOLDER'] = 'keys'

# Créer les dossiers nécessaires
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
os.makedirs(app.config['KEYS_FOLDER'], exist_ok=True)

# Générer les clés RSA si elles n'existent pas
PRIVATE_KEY_PATH = os.path.join(app.config['KEYS_FOLDER'], 'private_key.pem')
PUBLIC_KEY_PATH = os.path.join(app.config['KEYS_FOLDER'], 'public_key.pem')

def generate_keys():
    """Génère une paire de clés RSA"""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    
    # Sauvegarder la clé privée
    with open(PRIVATE_KEY_PATH, 'wb') as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    
    # Sauvegarder la clé publique
    public_key = private_key.public_key()
    with open(PUBLIC_KEY_PATH, 'wb') as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))
    
    return private_key, public_key

def load_private_key():
    """Charge la clé privée"""
    with open(PRIVATE_KEY_PATH, 'rb') as f:
        return serialization.load_pem_private_key(
            f.read(),
            password=None,
            backend=default_backend()
        )

def load_public_key():
    """Charge la clé publique"""
    with open(PUBLIC_KEY_PATH, 'rb') as f:
        return serialization.load_pem_public_key(
            f.read(),
            backend=default_backend()
        )

# Générer les clés au démarrage si elles n'existent pas
if not os.path.exists(PRIVATE_KEY_PATH) or not os.path.exists(PUBLIC_KEY_PATH):
    generate_keys()

def sign_document(file_data):
    """Signe un document avec la clé privée"""
    private_key = load_private_key()
    
    # Créer le hash du document
    digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
    digest.update(file_data)
    hash_value = digest.finalize()
    
    # Signer le hash
    signature = private_key.sign(
        hash_value,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    
    return signature, hash_value

def verify_signature(file_data, signature):
    """Vérifie la signature d'un document"""
    public_key = load_public_key()
    
    # Créer le hash du document
    digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
    digest.update(file_data)
    hash_value = digest.finalize()
    
    try:
        public_key.verify(
            signature,
            hash_value,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True, hash_value
    except Exception as e:
        return False, hash_value

HTML_TEMPLATE = '''
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Signature Numérique de Documents</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            padding: 20px;
        }
        
        .container {
            max-width: 900px;
            margin: 0 auto;
        }
        
        h1 {
            color: white;
            text-align: center;
            margin-bottom: 40px;
            font-size: 2.5em;
            text-shadow: 2px 2px 4px rgba(0,0,0,0.2);
        }
        
        .cards {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(400px, 1fr));
            gap: 30px;
        }
        
        .card {
            background: white;
            border-radius: 15px;
            padding: 30px;
            box-shadow: 0 10px 30px rgba(0,0,0,0.2);
        }
        
        .card h2 {
            color: #667eea;
            margin-bottom: 20px;
            font-size: 1.5em;
            display: flex;
            align-items: center;
            gap: 10px;
        }
        
        .icon {
            font-size: 1.2em;
        }
        
        .upload-area {
            border: 3px dashed #667eea;
            border-radius: 10px;
            padding: 30px;
            text-align: center;
            cursor: pointer;
            transition: all 0.3s;
            margin-bottom: 20px;
        }
        
        .upload-area:hover {
            background: #f8f9ff;
            border-color: #764ba2;
        }
        
        .upload-area.dragover {
            background: #f0f0ff;
            border-color: #764ba2;
        }
        
        input[type="file"] {
            display: none;
        }
        
        .file-info {
            background: #f8f9ff;
            padding: 15px;
            border-radius: 8px;
            margin: 15px 0;
            display: none;
        }
        
        .file-info.show {
            display: block;
        }
        
        .file-name {
            font-weight: bold;
            color: #667eea;
            margin-bottom: 5px;
        }
        
        .btn {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            border: none;
            padding: 12px 30px;
            border-radius: 25px;
            cursor: pointer;
            font-size: 16px;
            font-weight: bold;
            width: 100%;
            transition: transform 0.2s, box-shadow 0.2s;
        }
        
        .btn:hover {
            transform: translateY(-2px);
            box-shadow: 0 5px 15px rgba(102, 126, 234, 0.4);
        }
        
        .btn:disabled {
            background: #ccc;
            cursor: not-allowed;
            transform: none;
        }
        
        .result {
            margin-top: 20px;
            padding: 20px;
            border-radius: 10px;
            display: none;
        }
        
        .result.show {
            display: block;
        }
        
        .result.success {
            background: #d4edda;
            border: 2px solid #28a745;
            color: #155724;
        }
        
        .result.error {
            background: #f8d7da;
            border: 2px solid #dc3545;
            color: #721c24;
        }
        
        .result-title {
            font-weight: bold;
            font-size: 1.2em;
            margin-bottom: 10px;
        }
        
        .hash-display {
            background: white;
            padding: 10px;
            border-radius: 5px;
            font-family: monospace;
            word-break: break-all;
            font-size: 0.9em;
            margin-top: 10px;
        }
        
        .download-link {
            display: inline-block;
            margin-top: 15px;
            padding: 10px 20px;
            background: #28a745;
            color: white;
            text-decoration: none;
            border-radius: 5px;
            transition: background 0.3s;
        }
        
        .download-link:hover {
            background: #218838;
        }
        
        .signature-input {
            width: 100%;
            padding: 10px;
            border: 2px solid #667eea;
            border-radius: 8px;
            margin: 15px 0;
            font-family: monospace;
            font-size: 0.9em;
        }
        
        .loader {
            border: 4px solid #f3f3f3;
            border-top: 4px solid #667eea;
            border-radius: 50%;
            width: 40px;
            height: 40px;
            animation: spin 1s linear infinite;
            margin: 20px auto;
            display: none;
        }
        
        .loader.show {
            display: block;
        }
        
        @keyframes spin {
            0% { transform: rotate(0deg); }
            100% { transform: rotate(360deg); }
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>Signature Numérique de Documents</h1>
        
        <div class="cards">
            <!-- Carte de signature -->
            <div class="card">
                <h2><span class="icon"></span> Signer un Document</h2>
                
                <div class="upload-area" id="signUpload" onclick="document.getElementById('signFile').click()">
                    <p>📄 Cliquez ou déposez un fichier ici</p>
                    <p style="font-size: 0.9em; color: #666; margin-top: 10px;">Formats acceptés: PDF, DOC, TXT, etc.</p>
                </div>
                
                <input type="file" id="signFile" accept="*/*">
                
                <div class="file-info" id="signFileInfo">
                    <div class="file-name" id="signFileName"></div>
                    <div id="signFileSize"></div>
                </div>
                
                <button class="btn" id="signBtn" disabled>Signer le Document</button>
                
                <div class="loader" id="signLoader"></div>
                
                <div class="result" id="signResult">
                    <div class="result-title"> Document signé avec succès!</div>
                    <p>Hash SHA-256:</p>
                    <div class="hash-display" id="signHash"></div>
                    <a href="#" class="download-link" id="downloadSignature" download="signature.sig">📥 Télécharger la Signature</a>
                </div>
            </div>
            
            <!-- Carte de vérification -->
            <div class="card">
                <h2><span class="icon"></span> Vérifier un Document</h2>
                
                <div class="upload-area" id="verifyUpload" onclick="document.getElementById('verifyFile').click()">
                    <p>📄 Sélectionnez le document original</p>
                </div>
                
                <input type="file" id="verifyFile" accept="*/*">
                
                <div class="file-info" id="verifyFileInfo">
                    <div class="file-name" id="verifyFileName"></div>
                    <div id="verifyFileSize"></div>
                </div>
                
                <div style="margin: 20px 0;">
                    <label style="display: block; margin-bottom: 10px; font-weight: bold; color: #667eea;">
                        Fichier de signature (.sig):
                    </label>
                    <div class="upload-area" onclick="document.getElementById('signatureFile').click()" style="padding: 15px;">
                        <p id="signatureFileName">📎 Sélectionnez le fichier de signature</p>
                    </div>
                    <input type="file" id="signatureFile" accept=".sig">
                </div>
                
                <button class="btn" id="verifyBtn" disabled>Vérifier la Signature</button>
                
                <div class="loader" id="verifyLoader"></div>
                
                <div class="result" id="verifyResult"></div>
            </div>
        </div>
    </div>
    
    <script>
        // Gestion du drag & drop pour la signature
        const signUpload = document.getElementById('signUpload');
        const signFile = document.getElementById('signFile');
        const signFileInfo = document.getElementById('signFileInfo');
        const signBtn = document.getElementById('signBtn');
        
        signUpload.addEventListener('dragover', (e) => {
            e.preventDefault();
            signUpload.classList.add('dragover');
        });
        
        signUpload.addEventListener('dragleave', () => {
            signUpload.classList.remove('dragover');
        });
        
        signUpload.addEventListener('drop', (e) => {
            e.preventDefault();
            signUpload.classList.remove('dragover');
            signFile.files = e.dataTransfer.files;
            handleSignFileSelect();
        });
        
        signFile.addEventListener('change', handleSignFileSelect);
        
        function handleSignFileSelect() {
            if (signFile.files.length > 0) {
                const file = signFile.files[0];
                document.getElementById('signFileName').textContent = file.name;
                document.getElementById('signFileSize').textContent = `Taille: ${(file.size / 1024).toFixed(2)} KB`;
                signFileInfo.classList.add('show');
                signBtn.disabled = false;
            }
        }
        
        // Gestion de la signature
        signBtn.addEventListener('click', async () => {
            const formData = new FormData();
            formData.append('file', signFile.files[0]);
            
            document.getElementById('signLoader').classList.add('show');
            document.getElementById('signResult').classList.remove('show');
            signBtn.disabled = true;
            
            try {
                const response = await fetch('/sign', {
                    method: 'POST',
                    body: formData
                });
                
                const data = await response.json();
                
                if (data.success) {
                    document.getElementById('signHash').textContent = data.hash;
                    document.getElementById('downloadSignature').href = data.signature_url;
                    document.getElementById('signResult').classList.add('show', 'success');
                }
            } catch (error) {
                alert('Erreur lors de la signature: ' + error.message);
            } finally {
                document.getElementById('signLoader').classList.remove('show');
                signBtn.disabled = false;
            }
        });
        
        // Gestion de la vérification
        const verifyFile = document.getElementById('verifyFile');
        const signatureFile = document.getElementById('signatureFile');
        const verifyBtn = document.getElementById('verifyBtn');
        
        verifyFile.addEventListener('change', () => {
            if (verifyFile.files.length > 0) {
                const file = verifyFile.files[0];
                document.getElementById('verifyFileName').textContent = file.name;
                document.getElementById('verifyFileSize').textContent = `Taille: ${(file.size / 1024).toFixed(2)} KB`;
                document.getElementById('verifyFileInfo').classList.add('show');
                checkVerifyReady();
            }
        });
        
        signatureFile.addEventListener('change', () => {
            if (signatureFile.files.length > 0) {
                document.getElementById('signatureFileName').textContent = ` ${signatureFile.files[0].name}`;
                checkVerifyReady();
            }
        });
        
        function checkVerifyReady() {
            verifyBtn.disabled = !(verifyFile.files.length > 0 && signatureFile.files.length > 0);
        }
        
        verifyBtn.addEventListener('click', async () => {
            const formData = new FormData();
            formData.append('file', verifyFile.files[0]);
            formData.append('signature', signatureFile.files[0]);
            
            document.getElementById('verifyLoader').classList.add('show');
            document.getElementById('verifyResult').classList.remove('show');
            verifyBtn.disabled = true;
            
            try {
                const response = await fetch('/verify', {
                    method: 'POST',
                    body: formData
                });
                
                const data = await response.json();
                const resultDiv = document.getElementById('verifyResult');
                
                resultDiv.className = 'result show';
                if (data.valid) {
                    resultDiv.classList.add('success');
                    resultDiv.innerHTML = `
                        <div class="result-title">Signature Valide!</div>
                        <p>Le document est authentique et n'a pas été modifié.</p>
                        <p style="margin-top: 10px;">Hash SHA-256:</p>
                        <div class="hash-display">${data.hash}</div>
                    `;
                } else {
                    resultDiv.classList.add('error');
                    resultDiv.innerHTML = `
                        <div class="result-title">❌ Signature Invalide!</div>
                        <p>Le document a été modifié ou la signature ne correspond pas.</p>
                    `;
                }
            } catch (error) {
                alert('Erreur lors de la vérification: ' + error.message);
            } finally {
                document.getElementById('verifyLoader').classList.remove('show');
                checkVerifyReady();
            }
        });
    </script>
</body>
</html>
'''

@app.route('/')
def index():
    return render_template_string(HTML_TEMPLATE)

@app.route('/sign', methods=['POST'])
def sign():
    """Endpoint pour signer un document"""
    if 'file' not in request.files:
        return jsonify({'error': 'Aucun fichier fourni'}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'Nom de fichier vide'}), 400
    
    # Lire le contenu du fichier
    file_data = file.read()
    
    # Signer le document
    signature, hash_value = sign_document(file_data)
    
    # Sauvegarder la signature
    signature_filename = f"signature_{datetime.now().strftime('%Y%m%d_%H%M%S')}.sig"
    signature_path = os.path.join(app.config['UPLOAD_FOLDER'], signature_filename)
    
    with open(signature_path, 'wb') as f:
        f.write(signature)
    
    return jsonify({
        'success': True,
        'hash': hash_value.hex(),
        'signature_url': f'/download/{signature_filename}'
    })

@app.route('/verify', methods=['POST'])
def verify():
    """Endpoint pour vérifier une signature"""
    if 'file' not in request.files or 'signature' not in request.files:
        return jsonify({'error': 'Fichier ou signature manquant'}), 400
    
    file = request.files['file']
    signature_file = request.files['signature']
    
    # Lire les données
    file_data = file.read()
    signature = signature_file.read()
    
    # Vérifier la signature
    is_valid, hash_value = verify_signature(file_data, signature)
    
    return jsonify({
        'valid': is_valid,
        'hash': hash_value.hex()
    })

@app.route('/download/<filename>')
def download(filename):
    """Endpoint pour télécharger la signature"""
    file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
    return send_file(file_path, as_attachment=True)

@app.route('/public-key')
def get_public_key():
    """Endpoint pour télécharger la clé publique"""
    return send_file(PUBLIC_KEY_PATH, as_attachment=True, download_name='public_key.pem')

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
