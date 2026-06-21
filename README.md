# CryptoVault

**CryptoVault** is a secure web application demonstrating applied cryptography concepts, developed for the **CSE447 - Cryptography and Cryptanalysis** lab project.

🔗 **[Live Demo](https://cse-447-project-crypto-vault.vercel.app/)**

![CryptoVault Screenshot](images/1.png)

## Features

This project fulfills all the requirements of the CSE447 Lab project, integrating several cryptographic algorithms and best practices directly into the browser:

1. **Authentication System**: 
   - Users can securely **Login** and **Register**.
   - Passwords are **hashed and salted** before being stored in the local database.
   - Credential checking is handled by a dedicated authentication function.

2. **End-to-End Encryption**: 
   - User information (e.g., Full Name, Email) is **encrypted** when stored in the database and **decrypted** dynamically only when viewed by the authenticated user.
   - Users can create and view **Posts** that are securely encrypted and decrypted.

3. **Key Management Module**:
   - A dedicated key manager generates and securely handles cryptographic keys for each user session.

4. **Complete Database Security**:
   - Every major piece of information stored in the database (LocalStorage) is completely opaque, stored as Hex Ciphertext (using AES-CBC). 
   - Even if an attacker gains full access to the local database, no plaintext data can be retrieved.

5. **Data Integrity (MAC)**:
   - Includes **HMAC (Hash-based Message Authentication Code)** alongside AES-CBC to ensure data integrity and authenticity.

6. **ECC Key Exchange (Lab 7 Demo)**:
   - Features a live demonstration of Elliptic-Curve Cryptography (ECC) simulating a Diffie-Hellman key exchange between the user and a generated peer.

7. **Live Crypto Console**:
   - A built-in console provides real-time logs of all cryptographic operations occurring under the hood.

## Technologies Used

- **Frontend**: HTML5, CSS3, Vanilla JavaScript
- **Cryptography**: Web Crypto API (AES-CBC, HMAC, SHA-256, PBKDF2), ECC Key Exchange simulation
- **Storage**: Browser LocalStorage
- **Deployment**: Vercel

## How to Run Locally

1. Clone this repository or download the source code.
2. Simply open the `index.html` file in any modern web browser (or serve it via a local web server).
3. Register a new account to generate your local vault keys and explore the features!

## About

This project was developed as a comprehensive demonstration of applying theoretical cryptographic concepts to build a secure, practical web application for the **CSE447 - Cryptography and Cryptanalysis** course.
