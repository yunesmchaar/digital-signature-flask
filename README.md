# 🔐 Digital Document Signature – Flask & RSA

This project is a web application that allows users to **digitally sign and verify documents** using **asymmetric cryptography (RSA)**.

It demonstrates core concepts of **cybersecurity**, including:
- Data integrity  
- Authentication  
- Non-repudiation  

---

## 🚀 Features

- Automatic generation of **RSA 2048-bit key pair**
- Digital signature using **SHA-256 + RSA-PSS**
- Signature verification to detect document tampering
- Supports any file type (PDF, DOC, TXT, etc.)
- Simple and intuitive web interface
- Downloadable signature file and public key

---

## 🛠️ Tech Stack

- Python 3
- Flask
- Cryptography library
- RSA / SHA-256 / PSS
- HTML, CSS, JavaScript

---

## ⚙️ Installation

```bash
# Clone the repository
git clone https://github.com/your-username/digital-signature-flask.git
cd digital-signature-flask

# Install dependencies
pip install flask cryptography

# Run the application
python app.py

