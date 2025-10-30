import datetime
from colorama import Fore, Style

def log(message, level="INFO"):
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    colors = {
        "INFO": Fore.CYAN,
        "WARNING": Fore.YELLOW,
        "ERROR": Fore.RED
    }
    print(f"{colors.get(level, Fore.WHITE)}[{level}] {now}: {message}{Style.RESET_ALL}")
