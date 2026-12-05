# Pulse

Suivi de la consommation de données **par appareil** avec **quotas en Mo**, dans une interface en verre dépoli (style visionOS), pour Windows.

- Vitesse en direct, consommation du jour, de la semaine ou du mois (onglets du bas)
- Clic sur un appareil : nom, quota en Mo, interrupteur « quota actif »
- Anneau de progression, alerte à 80 % et 100 % (son, notification, anneau orange puis rouge)
- Historique des 14 derniers jours, mode clair et sombre
- Données dans `%APPDATA%\Pulse\donnees.json`

## Obtenir le .exe
Envoie ce dossier sur la branche `main` d'un dépôt GitHub : l'onglet **Actions** compile `Pulse.exe` (à télécharger dans *Artifacts*). Pour une version dans **Releases** : `git tag v1.0 && git push origin v1.0`.

## Utilisation
1. Installe **Npcap** (https://npcap.com, option « WinPcap API-compatible Mode »).
2. Active le **Point d'accès mobile** de Windows (idéalement avec le PC en câble Ethernet sur le routeur).
3. Connecte les téléphones au Wi-Fi du PC, lance `Pulse.exe` (administrateur). La capture démarre toute seule.

## Limites
- Seuls les appareils connectés au point d'accès du PC sont comptés ; le PC doit rester allumé.
- Les quotas alertent, ils ne coupent pas la connexion.
- Nécessite WebView2 (déjà présent sur Windows 11 et la plupart des Windows 10 à jour).
- Seules les tailles des paquets sont comptées. Préviens les personnes concernées.

## Lancer depuis le code
`pip install -r requirements.txt` puis `python pulse.py`
