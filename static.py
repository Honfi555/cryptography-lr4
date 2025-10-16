import os

from dotenv import load_dotenv

load_dotenv()

DES_KEY = os.getenv('DES_KEY')
