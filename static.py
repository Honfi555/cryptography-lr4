import os

from dotenv import load_dotenv

load_dotenv()

DES_KEY = os.getenv('DES_KEY')
DES_IV = os.getenv('DES_IV', None)
DES_MODE = os.getenv('DES_MODE', 'ECB')
