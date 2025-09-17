import os
import base64
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2

USER_DB_FILE = "user_db.txt"

class RadiusServer:
    def __init__(self):
        self.user_db = self.load_user_db()

    def load_user_db(self):
        user_db = {}
        if os.path.exists(USER_DB_FILE):
            with open(USER_DB_FILE, "r") as file:
                for line in file:
                    username, password_hash = line.strip().split(":")
                    user_db[username] = password_hash
        return user_db

    def save_user_db(self):
        with open(USER_DB_FILE, "w") as file:
            for username, password_hash in self.user_db.items():
                file.write(f"{username}:{password_hash}\n")

    def create_user(self, username, password):
        if username in self.user_db:
            print(f"Usuário {username} já existe!")
            return False

        password_hash = PBKDF2(password, b'salt', dkLen=32)
        self.user_db[username] = base64.b64encode(password_hash).decode("utf-8")
        self.save_user_db()
        print(f"Usuário {username} criado com sucesso!")
        return True

    def authenticate(self, username, password):
        if username in self.user_db:
            stored_hash = base64.b64decode(self.user_db[username])
            password_hash = PBKDF2(password, b'salt', dkLen=32)
            if password_hash == stored_hash:
                print(f"Autenticação bem-sucedida para {username}")
                return True
            else:
                print("Senha incorreta!")
        else:
            print("Usuário não encontrado!")
        return False

def generate_encryption_key(password):
    return PBKDF2(password, b'salt', dkLen=32)

def encrypt_message(key, message):
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(message.encode('utf-8'))
    return base64.b64encode(cipher.nonce + tag + ciphertext).decode('utf-8')

def decrypt_message(key, encrypted_message):
    data = base64.b64decode(encrypted_message)
    nonce, tag, ciphertext = data[:16], data[16:32], data[32:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag).decode('utf-8')

def main():
    server = RadiusServer()

    while True:
        print("\n1. Criar novo usuário")
        print("2. Autenticar usuário")
        print("3. Sair")
        choice = input("Escolha uma opção: ")

        if choice == "1":
            username = input("Digite o nome de usuário: ")
            password = input("Digite a senha: ")
            server.create_user(username, password)

        elif choice == "2":
            username = input("Digite o nome de usuário: ")
            password = input("Digite a senha: ")

            if not server.authenticate(username, password):
                print("Falha na autenticação. Acesso negado!")
                continue

            key = generate_encryption_key(password)

            message = input("Digite a mensagem a ser enviada: ")

            encrypted_message = encrypt_message(key, message)
            print(f"Mensagem criptografada: {encrypted_message}")

            decrypted_message = decrypt_message(key, encrypted_message)
            print(f"Mensagem descriptografada: {decrypted_message}")

        elif choice == "3":
            print("Saindo...")
            break
        else:
            print("Opção inválida. Tente novamente.")

if __name__ == "__main__":
    main()
