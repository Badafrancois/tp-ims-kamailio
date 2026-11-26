# TP IMS - Coeur IMS sur Kamailio (installation native)

ESMT Dakar - Master Telecom Multimedia - Pr Boudal Niang
Auteur : Francois BADA

Ubuntu 24.04, Kamailio 6.1.5 (P/I/S-CSCF), PyHSS, bind9, MariaDB, RTPEngine.
Domaine : ims.mnc001.mcc001.3gppnetwork.org, IP 10.10.10.10 (interface dummy0).

## Contenu
- kamailio/ : configurations P-CSCF, I-CSCF, S-CSCF
- pyhss/ : configuration du HSS
- bind/ : configuration DNS
- systemd/ : services systemd
- rtpengine/ : configuration RTPEngine
- netplan/ : interface dummy0
- scripts/ : simulateur de terminal (ims_ue.py) et test d'appel (ims_call.py)

## Tests
- Authentification IMS-AKA : python3 scripts/ims_ue.py
- Appel Alice vers Bob : python3 scripts/ims_call.py
