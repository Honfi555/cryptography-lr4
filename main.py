from des_encryptor import DES_Encryptor


def main() -> None:
	"""Точка запуска файла."""

	plaintext = b'secret message'
	encrypted = DES_Encryptor.encrypt(plaintext)
	decrypted = DES_Encryptor.decrypt(encrypted)

	return None


if __name__ == "__main__":
	main()
