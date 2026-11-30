# TP IMS : cœur IMS sur Kamailio (installation native)

**Établissement :** ESMT Dakar, Master Professionnel Télécommunication Multimédia
**Cours :** Réseaux télécoms multi-services, Pr Boudal Niang
**Auteur :** François BADA

Ce dépôt contient les fichiers de configuration et les scripts d'un cœur IMS complet déployé sur **une seule machine virtuelle Ubuntu 24.04, sans Docker**. Il permet de créer deux abonnés (Alice et Bob), de valider un **enregistrement IMS-AKA** et un **appel SIP** entre eux.

## Architecture

| Fonction | Rôle | Logiciel | Ports |
|---|---|---|---|
| P-CSCF | Premier point de contact du terminal | Kamailio, instance 1 | SIP 5060, Diameter 3871 |
| I-CSCF | Aiguilleur : interroge le HSS pour trouver le S-CSCF | Kamailio, instance 2 | SIP 4060, Diameter 3869 |
| S-CSCF | Enregistrement, authentification, routage des appels | Kamailio, instance 3 | SIP 6060, Diameter 3870 |
| HSS | Base des abonnés (interface Diameter Cx) | PyHSS | Diameter 3868, API 8080 |
| DNS | Retrouve les CSCF par leurs noms (A et SRV) | bind9 | 53 |
| Bases de données | Contacts, dialogues, liste des S-CSCF | MariaDB | 3306 |
| Relais média | Relaie les flux voix (RTP) | RTPEngine | 2223 (contrôle), 30000 à 40000 (RTP) |

- **Domaine IMS :** `ims.mnc001.mcc001.3gppnetwork.org` (MCC 001, MNC 01, réseau de test)
- **Adresse unique du cœur :** `10.10.10.10/32`, portée par l'interface virtuelle `dummy0`. Tous les composants partagent cette adresse ; seuls les ports les distinguent.

## Contenu du dépôt

| Dossier | Contenu |
|---|---|
| `kamailio/` | Configurations du P-CSCF, de l'I-CSCF et du S-CSCF |
| `pyhss/` | Configuration du HSS (`config.yaml`) |
| `bind/` | Configuration DNS : zone et enregistrement SRV |
| `systemd/` | Services systemd (Kamailio et PyHSS) |
| `rtpengine/` | Configuration de RTPEngine |
| `netplan/` | Interface virtuelle `dummy0` |
| `scripts/` | Simulateur de terminal `ims_ue.py` et test d'appel `ims_call.py` |

## Prérequis

- Une machine virtuelle **Ubuntu 24.04** (VirtualBox, par exemple) avec un accès Internet.
- Les commandes se tapent en **root**.
- Le dépôt cloné sur la machine : `git clone https://github.com/Badafrancois/tp-ims-kamailio`

## Procédure de déploiement

Les étapes doivent être suivies **dans l'ordre**, chaque composant dépendant du précédent.

### 1. Préparer la machine et l'adresse virtuelle

```bash
hostnamectl set-hostname ims
apt update && apt upgrade -y
```

Copier le fichier du dossier `netplan/` dans `/etc/netplan/`, puis l'appliquer :

```bash
netplan apply
ip -br addr        # dummy0 doit porter 10.10.10.10/32
```

> L'interface `enp0s3` reste en DHCP pour sortir sur Internet. L'adresse fixe de `dummy0` évite de tout reconfigurer quand la VM change de réseau.

### 2. Installer les paquets et compiler Kamailio 6.1

Les paquets Ubuntu de Kamailio n'embarquent pas tous les modules IMS : on compile donc la branche stable 6.1.

```bash
apt install -y build-essential bison flex pkg-config make git \
  libmysqlclient-dev libxml2-dev libssl-dev libsctp-dev libmnl-dev \
  mariadb-server bind9 redis-server sip-tester sngrep tshark rtpengine

git clone -b 6.1 --depth 1 https://github.com/kamailio/kamailio.git /usr/local/src/kamailio
cd /usr/local/src/kamailio
make cfg                 # prefix=/usr/local, ajoute les modules IMS
make -j$(nproc) all
make install
kamailio -v              # attendu : version 6.1.x
```

Créer un compte de service `kamailio` (sans mot de passe) : un serveur réseau ne doit pas tourner en root.

### 3. Configurer le DNS (bind9)

1. Copier la zone de `bind/` vers `/etc/bind/ims.mnc001.mcc001.3gppnetwork.org` et déclarer la zone dans `named.conf.local` (type `master`).
2. Dans `named.conf.options`, fixer les transmetteurs (forwarders) et désactiver la validation DNSSEC.
3. Configurer la machine pour utiliser son propre bind9 : fichier `/etc/systemd/resolved.conf.d/ims.conf` avec

```ini
[Resolve]
DNS=10.10.10.10
Domains=ims.mnc001.mcc001.3gppnetwork.org
```

Vérifier :

```bash
named-checkzone ims.mnc001.mcc001.3gppnetwork.org /etc/bind/ims.mnc001.mcc001.3gppnetwork.org
named-checkconf
systemctl restart named
dig +short pcscf.ims.mnc001.mcc001.3gppnetwork.org      # attendu : 10.10.10.10
dig +short SRV _sip._udp.ims.mnc001.mcc001.3gppnetwork.org   # attendu : 0 0 4060 icscf....
```

### 4. Créer les bases MariaDB

```bash
for db in pcscf scscf icscf; do mysql -e "CREATE DATABASE $db;"; done
```

Importer les tables avec les scripts SQL livrés avec Kamailio (`utils/kamctl/mysql`, `misc/examples/ims/...`), **en commençant par `standard-create.sql`**, qui crée la table `version` dont les autres scripts ont besoin.

Déclarer le S-CSCF auprès de l'I-CSCF :

```bash
mysql icscf -e "INSERT INTO nds_trusted_domains VALUES (1, 'ims.mnc001.mcc001.3gppnetwork.org');"
mysql icscf -e "INSERT INTO s_cscf VALUES (1, 'First and only S-CSCF', 'sip:scscf.ims.mnc001.mcc001.3gppnetwork.org:6060');"
mysql icscf -e "INSERT INTO s_cscf_capabilities VALUES (1, 1, 0), (2, 1, 1);"
```

Créer trois comptes (`pcscf`, `scscf`, `icscf`), chacun avec tous les droits sur **sa seule base**, en `localhost` pour l'I-CSCF et en `127.0.0.1` pour le P-CSCF et le S-CSCF. Le TP utilise le mot de passe d'exemple `heslo` : **à changer** en dehors d'un TP.

### 5. Installer le HSS (PyHSS)

```bash
git clone https://github.com/nickvsnetworking/pyhss /opt/pyhss
cd /opt/pyhss
python3 -m venv .venv
.venv/bin/pip3 install -r requirements.txt
```

Copier `pyhss/config.yaml` vers `/opt/pyhss/config.yaml`. Les clés modifiées pour le TP :

| Section | Clé | Valeur |
|---|---|---|
| `hss` | `bind_ip` | `["10.10.10.10"]` |
| `hss` | `OriginHost` | `"hss.ims.mnc001.mcc001.3gppnetwork.org"` |
| `hss` | `OriginRealm` | `"ims.mnc001.mcc001.3gppnetwork.org"` |
| `api` | `bind_ip` | `"0.0.0.0"` |

> Le fichier est en YAML : espaces uniquement, pas de tabulation. `OriginHost` doit être identique au `Peer` déclaré dans les fichiers `.xml` des CSCF.

Installer les services de `systemd/` (`pyhss-diameter.service`, `pyhss-hss.service`, `pyhss-api.service`) dans `/etc/systemd/system/`, puis :

```bash
systemctl daemon-reload
systemctl enable --now pyhss-diameter pyhss-hss pyhss-api
systemctl is-active pyhss-diameter pyhss-hss pyhss-api   # attendu : trois "active"
ss -tlnp | grep -E "3868|8080"
```

### 6. Configurer le P-CSCF, l'I-CSCF et le S-CSCF

Copier les configurations du dossier `kamailio/` dans trois dossiers indépendants :

- `/etc/kamailio_pcscf`
- `/etc/kamailio_icscf`
- `/etc/kamailio_scscf`

Chaque dossier contient `kamailio.cfg`, un fichier `.cfg` propre à l'instance et un fichier `.xml` (pile Diameter). Points propres à chaque instance :

| Élément | P-CSCF | I-CSCF | S-CSCF |
|---|---|---|---|
| Écoute SIP | 10.10.10.10:5060 | 10.10.10.10:4060 | 10.10.10.10:6060 |
| Base de données | `pcscf` (127.0.0.1) | `icscf` (localhost) | `scscf` (127.0.0.1) |
| Acceptor Diameter | 10.10.10.10:3871 | 10.10.10.10:3869 | 10.10.10.10:3870 |
| Peer Diameter | PCRF, inutilisé | HSS, port 3868 | HSS, port 3868 |

Adaptations par rapport aux exemples de Kamailio :

- l'adresse fictive `11.22.33.44` est remplacée par `10.10.10.10` ;
- côté P-CSCF, les options `WITH_RX`, `WITH_RX_REG`, `WITH_RX_CALL` et `WITH_IPSEC` sont désactivées (pas de PCRF ni de terminal VoLTE) ; `WITH_NAT`, `FORCE_RTPRELAY` et `WITH_TCP` sont conservées ;
- côté S-CSCF, les lignes de `dispatcher.list` sont mises en commentaire (passerelles d'un opérateur réel, injoignables ici).

Tester la syntaxe de chaque instance :

```bash
kamailio -c -f /etc/kamailio_pcscf/kamailio.cfg    # attendu : config file ok, exiting...
```

(même commande pour `icscf` et `scscf`)

### 7. Configurer RTPEngine

Dans la section `[rtpengine]` de `/etc/rtpengine/rtpengine.conf` (fichier du dossier `rtpengine/`) :

```ini
interface = 10.10.10.10
listen-ng = 127.0.0.1:2223
port-min = 30000
port-max = 40000
```

Si le service refuse de démarrer à cause du module noyau, ajouter `table = -1` dans la même section, puis :

```bash
systemctl restart rtpengine-daemon
```

### 8. Démarrer les services Kamailio

Installer le modèle `kamailio-ims@.service` et son dossier `kamailio-ims@.service.d/` (fichier `rundir.conf`, qui recrée `/var/run/kamailio` à chaque démarrage) depuis `systemd/`. Puis, **dans cet ordre** (chaque CSCF a besoin du précédent) :

```bash
systemctl daemon-reload
for s in icscf scscf pcscf; do systemctl enable --now kamailio-ims@$s; sleep 3; done
systemctl is-active kamailio-ims@icscf kamailio-ims@scscf kamailio-ims@pcscf   # trois "active"
ss -lunp | grep -E "5060|4060|6060"
ss -tnp | grep :3868                                  # deux sessions Diameter ETABLIES
```

### 9. Créer les abonnés Alice et Bob

Les abonnés se créent dans PyHSS par son API REST (documentation interactive sur `http://10.10.10.10:8080/docs`). Pour chacun, créer une entrée d'authentification (AuC), un abonné et un abonné IMS :

| Abonné | IMSI | Numéro | `auc_id` |
|---|---|---|---|
| Alice | `001010000010001` | 10001 | 1 |
| Bob | `001010000010002` | 10002 | 2 |

Vérifier que les deux existent :

```bash
curl -s http://10.10.10.10:8080/ims_subscriber/list | grep -o '"imsi": "[0-9]*"'
```

## Tests de validation

Copier les scripts dans `/root` et les lancer avec le Python de l'environnement virtuel de PyHSS (il contient les modules nécessaires).

### Enregistrement IMS-AKA

```bash
cd ~
/opt/pyhss/.venv/bin/python3 scripts/ims_ue.py                         # Alice
/opt/pyhss/.venv/bin/python3 scripts/ims_ue.py 001010000010002 2       # Bob
```

Résultat attendu : `MAC-A OK`, puis `200 OK`.

Déroulement : le terminal envoie un `REGISTER` ; le P-CSCF le transmet à l'I-CSCF, qui interroge le HSS (UAR/UAA) puis passe au S-CSCF, qui demande un défi (MAR/MAA). Le terminal reçoit un `401` avec RAND et AUTN, calcule la réponse et renvoie un second `REGISTER` ; le S-CSCF enregistre l'abonné (SAR/SAA) et répond `200 OK`.

### Appel Alice vers Bob

```bash
cd ~
/opt/pyhss/.venv/bin/python3 scripts/ims_call.py
```

Résultat attendu : `APPEL REUSSI : INVITE, 180, 200, ACK, BYE`.

### Capture des trames (optionnel)

```bash
tshark -i any -w ~/appel.pcap -a duration:40 \
  -f "port 5060 or port 4060 or port 6060 or port 3868 or port 2223" 2>/dev/null &
sleep 3; /opt/pyhss/.venv/bin/python3 ~/scripts/ims_call.py

tshark -r ~/appel.pcap -Y sip -t r            # messages SIP
tshark -r ~/appel.pcap -q -z flow,sip,standard # diagramme d'échanges
tshark -r ~/appel.pcap -Y diameter            # échanges UAR/UAA, MAR/MAA, SAR/SAA
```

## Dépannage

| Erreur | Cause probable |
|---|---|
| `unknown command, missing loadmodule?` au démarrage de Kamailio | Modules IMS non compilés : refaire `make cfg` puis `make install` |
| `478 Unresolvable destination` | DNS incorrect : vérifier la zone et l'enregistrement SRV (étape 3) |
| `Access denied` | Compte MariaDB absent ou mal configuré (étape 4) |
| `could not resolve` au démarrage du S-CSCF | Lignes de `dispatcher.list` non mises en commentaire (étape 6) |
| `5xx` sur l'`INVITE` | RTPEngine absent ou arrêté (étape 7) |
| Aucune session Diameter | `bind_ip` ou `OriginHost` du HSS différent de ce qu'attendent les CSCF (étape 5) |

## Limites

Plateforme de TP sur une seule machine : terminaux simulés par des scripts Python, un seul S-CSCF, mots de passe d'exemple. Voir la conclusion du rapport pour les améliorations possibles.
##
Rapport Complet : Voir TP_IMS 
