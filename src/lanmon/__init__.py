"""LAN Monitor."""

import warnings

__version__ = "0.1.0"

# scapy importa parámetros FFDH que `cryptography` marca como obsoletos. No usamos ese
# intercambio de claves, así que se oculta solo este aviso y se conservan los demás.
warnings.filterwarnings("ignore", message="Diffie-Hellman over finite fields")
