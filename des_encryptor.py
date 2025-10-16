"""
Реализация алгоритма шифрования DES (Data Encryption Standard)
с использованием переменных из .env файла
"""
from typing import List

from static import DES_KEY, DES_MODE, DES_IV


class DESConfig:
	"""Класс для хранения конфигурации DES из .env файла"""
	# Статические переменные из .env
	KEY = DES_KEY # Ключ шифрования по умолчанию
	MODE = DES_MODE
	IV = DES_IV 				# Вектор инициализации (для CBC режима)

	# Таблица начальной перестановки IP
	IP = [
		58, 50, 42, 34, 26, 18, 10, 2,
		60, 52, 44, 36, 28, 20, 12, 4,
		62, 54, 46, 38, 30, 22, 14, 6,
		64, 56, 48, 40, 32, 24, 16, 8,
		57, 49, 41, 33, 25, 17, 9, 1,
		59, 51, 43, 35, 27, 19, 11, 3,
		61, 53, 45, 37, 29, 21, 13, 5,
		63, 55, 47, 39, 31, 23, 15, 7
	]

	# Таблица конечной перестановки IP-1
	IP_INV = [
		40, 8, 48, 16, 56, 24, 64, 32,
		39, 7, 47, 15, 55, 23, 63, 31,
		38, 6, 46, 14, 54, 22, 62, 30,
		37, 5, 45, 13, 53, 21, 61, 29,
		36, 4, 44, 12, 52, 20, 60, 28,
		35, 3, 43, 11, 51, 19, 59, 27,
		34, 2, 42, 10, 50, 18, 58, 26,
		33, 1, 41, 9, 49, 17, 57, 25
	]

	# Таблица перестановки со сжатием PC-1
	PC1 = [
		57, 49, 41, 33, 25, 17, 9,
		1, 58, 50, 42, 34, 26, 18,
		10, 2, 59, 51, 43, 35, 27,
		19, 11, 3, 60, 52, 44, 36,
		63, 55, 47, 39, 31, 23, 15,
		7, 62, 54, 46, 38, 30, 22,
		14, 6, 61, 53, 45, 37, 29,
		21, 13, 5, 28, 20, 12, 4
	]

	# Таблица перестановки со сжатием PC-2
	PC2 = [
		14, 17, 11, 24, 1, 5,
		3, 28, 15, 6, 21, 10,
		23, 19, 12, 4, 26, 8,
		16, 7, 27, 20, 13, 2,
		41, 52, 31, 37, 47, 55,
		30, 40, 51, 45, 33, 48,
		44, 49, 39, 56, 34, 53,
		46, 42, 50, 36, 29, 32
	]

	# Величина сдвига для каждого раунда
	SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

	# Таблица расширения E
	E = [
		32, 1, 2, 3, 4, 5,
		4, 5, 6, 7, 8, 9,
		8, 9, 10, 11, 12, 13,
		12, 13, 14, 15, 16, 17,
		16, 17, 18, 19, 20, 21,
		20, 21, 22, 23, 24, 25,
		24, 25, 26, 27, 28, 29,
		28, 29, 30, 31, 32, 1
	]

	# Таблица перестановки P
	P = [
		16, 7, 20, 21,
		29, 12, 28, 17,
		1, 15, 23, 26,
		5, 18, 31, 10,
		2, 8, 24, 14,
		32, 27, 3, 9,
		19, 13, 30, 6,
		22, 11, 4, 25
	]

	# S-блоки (таблицы замен)
	S_BOXES = [
		# S1
		[
			[14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
			[0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
			[4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
			[15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13]
		],
		# S2
		[
			[15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
			[3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
			[0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
			[13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9]
		],
		# S3
		[
			[10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
			[13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
			[13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
			[1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12]
		],
		# S4
		[
			[7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
			[13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
			[10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
			[3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14]
		],
		# S5
		[
			[2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
			[14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
			[4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
			[11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3]
		],
		# S6
		[
			[12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
			[10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
			[9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
			[4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13]
		],
		# S7
		[
			[4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
			[13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
			[1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
			[6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12]
		],
		# S8
		[
			[13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
			[1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
			[7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
			[2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]
		]
	]


class DES:
	"""Класс для шифрования и дешифрования по алгоритму DES"""

	def __init__(self, key: str = None):
		"""
		Инициализация DES с ключом

		Args:
			key: Ключ шифрования (строка из 8 символов)
		"""
		self.key = key if key else DESConfig.KEY
		self.round_keys = self._generate_round_keys()

	@staticmethod
	def _string_to_bits(text: str) -> List[int]:
		"""Преобразование строки в список битов"""
		bits = []
		for char in text:
			byte = ord(char)
			for i in range(7, -1, -1):
				bits.append((byte >> i) & 1)
		return bits

	@staticmethod
	def _bits_to_string(bits: List[int]) -> str:
		"""Преобразование списка битов в строку"""
		chars = []
		for i in range(0, len(bits), 8):
			byte = 0
			for j in range(8):
				if i + j < len(bits):
					byte = (byte << 1) | bits[i + j]
			chars.append(chr(byte))
		return ''.join(chars)

	@staticmethod
	def _permute(bits: List[int], table: List[int]) -> List[int]:
		"""Перестановка битов согласно таблице"""
		return [bits[i - 1] for i in table]

	@staticmethod
	def _left_shift(bits: List[int], n: int) -> List[int]:
		"""Циклический сдвиг влево на n позиций"""
		return bits[n:] + bits[:n]

	@staticmethod
	def _xor(bits1: List[int], bits2: List[int]) -> List[int]:
		"""Побитовое XOR двух списков битов"""
		return [b1 ^ b2 for b1, b2 in zip(bits1, bits2)]

	def _generate_round_keys(self) -> List[List[int]]:
		"""Генерация 16 раундовых ключей"""
		# Преобразуем ключ в биты (дополняем до 8 символов если нужно)
		key_str = self.key.ljust(8)[:8]
		key_bits = self._string_to_bits(key_str)

		# Применяем перестановку PC-1, вырезаем биты чётности
		key_permuted = self._permute(key_bits, DESConfig.PC1)

		# Разделяем на две половины по 28 бит
		C = key_permuted[:28]
		D = key_permuted[28:]

		round_keys = []
		for i in range(16):
			# Циклический сдвиг
			C = self._left_shift(C, DESConfig.SHIFTS[i])
			D = self._left_shift(D, DESConfig.SHIFTS[i])

			# Объединяем и применяем PC-2
			CD = C + D
			# уменьшаем до 48 битов
			round_key = self._permute(CD, DESConfig.PC2)
			round_keys.append(round_key)

		return round_keys

	def _s_box_substitution(self, bits: List[int]) -> List[int]:
		"""Применение S-блоков"""
		result = []
		for i in range(8):
			# Берём 6 битов для каждого S-блока
			block = bits[i * 6:(i + 1) * 6]

			# Первый и последний биты определяют строку
			row = (block[0] << 1) | block[5]

			# Средние 4 бита определяют столбец
			col = (block[1] << 3) | (block[2] << 2) | (block[3] << 1) | block[4]

			# Получаем значение из S-блока
			val = DESConfig.S_BOXES[i][row][col]

			# Преобразуем в 4 бита
			for j in range(3, -1, -1):
				result.append((val >> j) & 1)

		return result

	def _f_function(self, right: List[int], round_key: List[int]) -> List[int]:
		"""Функция шифрования f"""
		# Расширение E
		expanded = self._permute(right, DESConfig.E)

		# XOR с раундовым ключом
		xored = self._xor(expanded, round_key)

		# Применение S-блоков
		substituted = self._s_box_substitution(xored)

		# Перестановка P
		result = self._permute(substituted, DESConfig.P)

		return result

	def _process_block(self, block_bits: List[int], encrypt: bool = True) -> List[int]:
		"""Обработка одного 64-битного блока"""
		# Начальная перестановка IP
		permuted = self._permute(block_bits, DESConfig.IP)

		# Разделяем на левую и правую половины
		left = permuted[:32]
		right = permuted[32:]

		# 16 раундов шифрования
		keys = self.round_keys if encrypt else self.round_keys[::-1]
		for round_key in keys:
			# Сохраняем правую часть
			temp = right

			# Новая правая часть = старая левая XOR f(старая правая, ключ)
			right = self._xor(left, self._f_function(right, round_key))

			# Новая левая часть = старая правая
			left = temp

		# Объединяем (правая часть слева!)
		combined = right + left

		# Конечная перестановка IP-1
		result = self._permute(combined, DESConfig.IP_INV)

		return result

	def encrypt(self, plaintext: str) -> str:
		"""
		Шифрование текста

		Args:
			plaintext: Открытый текст

		Returns:
			Зашифрованный текст в виде hex строки
		"""
		# Дополняем текст до кратности 8 байт
		padded = plaintext.ljust((len(plaintext) + 7) // 8 * 8)

		# Преобразуем в биты
		bits = self._string_to_bits(padded)

		# Обрабатываем блоками по 64 бита
		encrypted_bits = []
		for i in range(0, len(bits), 64):
			block = bits[i:i + 64]
			encrypted_block = self._process_block(block, encrypt=True)
			encrypted_bits.extend(encrypted_block)

		# Преобразуем биты в hex строку
		hex_str = ''
		for i in range(0, len(encrypted_bits), 8):
			byte = 0
			for j in range(8):
				byte = (byte << 1) | encrypted_bits[i + j]
			hex_str += f'{byte:02x}'

		return hex_str

	def decrypt(self, ciphertext_hex: str) -> str:
		"""
		Дешифрование текста

		Args:
			ciphertext_hex: Зашифрованный текст в hex формате

		Returns:
			Расшифрованный текст
		"""
		# Преобразуем hex в биты
		bits = []
		for i in range(0, len(ciphertext_hex), 2):
			byte = int(ciphertext_hex[i:i + 2], 16)
			for j in range(7, -1, -1):
				bits.append((byte >> j) & 1)

		# Обрабатываем блоками по 64 бита
		decrypted_bits = []
		for i in range(0, len(bits), 64):
			block = bits[i:i + 64]
			decrypted_block = self._process_block(block, encrypt=False)
			decrypted_bits.extend(decrypted_block)

		# Преобразуем биты в строку
		plaintext = self._bits_to_string(decrypted_bits)

		return plaintext.rstrip()


# Статические методы для быстрого доступа
class DESEncryptor:
	"""Класс-обертка со статическими методами"""

	_instance = None

	@classmethod
	def _get_instance(cls) -> DES:
		"""Получение единственного экземпляра DES"""
		if cls._instance is None:
			cls._instance = DES()
		return cls._instance

	@staticmethod
	def encrypt(plaintext: str, key: str = None) -> str:
		"""
		Статический метод шифрования

		Args:
			plaintext: Открытый текст
			key: Ключ шифрования (если None, используется из .env)

		Returns:
			Зашифрованный текст в hex формате
		"""
		if key:
			des = DES(key)
			return des.encrypt(plaintext)
		else:
			return DESEncryptor._get_instance().encrypt(plaintext)

	@staticmethod
	def decrypt(ciphertext_hex: str, key: str = None) -> str:
		"""
		Статический метод дешифрования

		Args:
			ciphertext_hex: Зашифрованный текст в hex формате
			key: Ключ шифрования (если None, используется из .env)

		Returns:
			Расшифрованный текст
		"""
		if key:
			des = DES(key)
			return des.decrypt(ciphertext_hex)
		else:
			return DESEncryptor._get_instance().decrypt(ciphertext_hex)


if __name__ == '__main__':
	# Пример использования
	print("=== Тестирование DES ===")
	print(f"Ключ из .env: {DESConfig.KEY}")
	print(f"Режим: {DESConfig.MODE}")

	# Тест с примером
	plaintext = "botanica"
	key = "ecliptic"

	print(f"\nОткрытый текст: {plaintext}")
	print(f"Ключ: {key}")

	# Шифрование
	encrypted = DESEncryptor.encrypt(plaintext, key)
	print(f"Зашифрованный текст (hex): {encrypted}")

	# Дешифрование
	decrypted = DESEncryptor.decrypt(encrypted, key)
	print(f"Расшифрованный текст: {decrypted}")

	# Проверка
	if plaintext == decrypted.strip():
		print("\n✓ Тест пройден успешно!")
	else:
		print("\n✗ Ошибка в шифровании/дешифровании")
