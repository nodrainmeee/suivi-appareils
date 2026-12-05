"""
Pulse : consommation de données par appareil, avec quotas en Mo.
Les appareils se connectent au Point d'accès mobile de Windows ; Pulse compte la
taille des paquets de chacun (jamais le contenu).
Prérequis : Npcap (https://npcap.com), lancé en administrateur.
"""
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
from datetime import date

import webview
from scapy.all import IP, AsyncSniffer, conf

try:
    import winsound
except ImportError:
    winsound = None

DOSSIER = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "Pulse")
FICHIER = os.path.join(DOSSIER, "donnees.json")
os.makedirs(DOSSIER, exist_ok=True)
MO = 1024 * 1024
SEUIL = 80
REGEX_ARP = re.compile(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+\w+")


def ressource(*chemin):
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, *chemin)


def cle_periode(d, periode):
    if periode == "jour":
        return d.isoformat()
    if periode == "semaine":
        a, s, _ = d.isocalendar()
        return f"{a}-S{s:02d}"
    return d.strftime("%Y-%m")


class Moteur:
    def __init__(self):
        self.etat = {"jours": {}, "noms": {}, "quotas": {}, "periode": "jour", "theme": "light"}
        try:
            with open(FICHIER, "r", encoding="utf-8") as f:
                self.etat.update(json.load(f))
        except (OSError, ValueError):
            pass
        self.verrou = threading.RLock()
        self.tampon, self.ip_vers_id, self.noms_auto, self.resolus = {}, {}, {}, set()
        self.vitesses, self.vit_total = {}, (0, 0)
        self.alertes, self.messages = set(), []
        self.premiere = True
        self.sniffer, self.erreur, self.prefixe, self.passerelle = None, "", None, None
        self.interfaces = []
        self.actif = True
        self.lister()
        for i, (_, _, ip) in enumerate(self.interfaces):
            if ip.startswith("192.168.137."):
                self.demarrer(i)
                break
        threading.Thread(target=self.boucle, daemon=True).start()
        threading.Thread(target=self.boucle_arp, daemon=True).start()

    # ----- interfaces et capture -----
    def lister(self):
        try:
            conf.ifaces.reload()
        except Exception:
            pass
        self.interfaces = []
        for _, itf in conf.ifaces.items():
            ip = getattr(itf, "ip", "") or ""
            if ip and ip != "0.0.0.0" and not ip.startswith(("127.", "169.254.")):
                desc = getattr(itf, "description", None) or getattr(itf, "name", "?")
                self.interfaces.append((f"{desc} - {ip}", itf, ip))

    def demarrer(self, i):
        self.arreter()
        _, itf, ip = self.interfaces[i]
        self.passerelle, self.prefixe = ip, ".".join(ip.split(".")[:3]) + "."
        try:
            self.sniffer = AsyncSniffer(iface=itf, filter="ip", prn=self.paquet, store=False)
            self.sniffer.start()
            self.erreur = ""
        except Exception as e:
            self.sniffer = None
            self.erreur = f"Capture impossible : {e}. Vérifie Npcap et les droits administrateur."

    def arreter(self):
        if self.sniffer:
            try:
                self.sniffer.stop()
            except Exception:
                pass
        self.sniffer = None

    def client(self, ip):
        return (ip.startswith(self.prefixe) and ip != self.passerelle
                and not ip.endswith((".255", ".0")))

    def paquet(self, pkt):
        if IP not in pkt:
            return
        taille, src, dst = len(pkt), pkt[IP].src, pkt[IP].dst
        with self.verrou:
            if self.client(dst):
                self.tampon.setdefault(dst, [0, 0])[0] += taille
            if self.client(src):
                self.tampon.setdefault(src, [0, 0])[1] += taille

    def boucle_arp(self):
        while self.actif:
            try:
                sortie = subprocess.run(["arp", "-a"], capture_output=True, text=True,
                                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
                for ip, mac in REGEX_ARP.findall(sortie):
                    self.ip_vers_id[ip] = mac.lower().replace("-", ":")
            except Exception:
                pass
            for ip, ident in list(self.ip_vers_id.items()):
                if ip not in self.resolus:
                    self.resolus.add(ip)
                    try:
                        self.noms_auto[ident] = socket.gethostbyaddr(ip)[0].split(".")[0]
                    except Exception:
                        pass
            time.sleep(10)

    # ----- calculs -----
    def nom(self, ident):
        return self.etat["noms"].get(ident) or self.noms_auto.get(ident) or ident

    def utilise(self, ident):
        cle = cle_periode(date.today(), self.etat["periode"])
        total = 0
        for j, appareils in self.etat["jours"].items():
            if ident in appareils and cle_periode(date.fromisoformat(j), self.etat["periode"]) == cle:
                total += appareils[ident]["recu"] + appareils[ident]["envoye"]
        return total

    def boucle(self):
        derniere = 0
        while self.actif:
            time.sleep(1)
            with self.verrou:
                tampon, self.tampon = self.tampon, {}
                jour = self.etat["jours"].setdefault(date.today().isoformat(), {})
                self.vitesses, tr, te = {}, 0, 0
                for ip, (r, e) in tampon.items():
                    ident = self.ip_vers_id.get(ip, ip)
                    v = jour.setdefault(ident, {"recu": 0, "envoye": 0})
                    v["recu"] += r
                    v["envoye"] += e
                    a = self.vitesses.get(ident, (0, 0))
                    self.vitesses[ident] = (a[0] + r, a[1] + e)
                    tr, te = tr + r, te + e
                self.vit_total = (tr, te)
                self.verifier_quotas()
                if time.time() - derniere > 10:
                    derniere = time.time()
                    self.sauver()

    def verifier_quotas(self):
        cle = cle_periode(date.today(), self.etat["periode"])
        for ident, q in self.etat["quotas"].items():
            if not q.get("actif") or q["mo"] <= 0:
                continue
            pct = self.utilise(ident) / (q["mo"] * MO) * 100
            for seuil in (SEUIL, 100):
                k = (cle, ident, seuil)
                if pct >= seuil and k not in self.alertes:
                    self.alertes.add(k)
                    if not self.premiere:
                        txt = ("a dépassé son quota" if seuil == 100 else f"a atteint {SEUIL} % de son quota")
                        self.messages.append(f"{self.nom(ident)} {txt} ({q['mo']:g} Mo).")
                        if winsound:
                            winsound.MessageBeep()
        self.premiere = False

    def sauver(self):
        try:
            tmp = FICHIER + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.etat, f, indent=1, ensure_ascii=False)
            os.replace(tmp, FICHIER)
        except OSError:
            pass

    def fermer(self):
        self.actif = False
        self.arreter()
        with self.verrou:
            self.sauver()


class Api:
    """Fonctions appelables depuis l'interface (le moteur reste privé)."""

    def __init__(self, moteur):
        self._m = moteur

    def etat(self):
        m = self._m
        with m.verrou:
            jour = m.etat["jours"].get(date.today().isoformat(), {})
            ids = set(jour) | set(m.etat["quotas"])
            if m.prefixe:
                ids |= {i for ip, i in m.ip_vers_id.items() if m.client(ip)}
            ips = {i: ip for ip, i in m.ip_vers_id.items()}
            appareils, total = [], 0
            for ident in ids:
                v = jour.get(ident, {"recu": 0, "envoye": 0})
                q = m.etat["quotas"].get(ident, {"mo": 0, "actif": False})
                utilise = m.utilise(ident)
                pct = utilise / (q["mo"] * MO) * 100 if q["actif"] and q["mo"] > 0 else None
                vit = m.vitesses.get(ident, (0, 0))
                total += v["recu"] + v["envoye"]
                appareils.append({"id": ident, "nom": m.nom(ident), "ip": ips.get(ident, ""),
                                  "dl": vit[0], "ul": vit[1], "jour": v["recu"] + v["envoye"],
                                  "utilise": utilise, "mo": q["mo"], "actif": q["actif"], "pct": pct})
            appareils.sort(key=lambda a: a["nom"].lower())
            msgs, m.messages = m.messages, []
            return {"capture": m.sniffer is not None, "erreur": m.erreur, "periode": m.etat["periode"],
                    "theme": m.etat["theme"], "dl": m.vit_total[0], "ul": m.vit_total[1],
                    "total": total, "appareils": appareils, "messages": msgs}

    def interfaces(self):
        m = self._m
        m.lister()
        return [{"label": l, "auto": ip.startswith("192.168.137.")} for l, _, ip in m.interfaces]

    def demarrer(self, i):
        self._m.demarrer(int(i))

    def arreter(self):
        self._m.arreter()

    def appareil(self, ident, nom, mo, actif):
        m = self._m
        with m.verrou:
            if nom and nom != ident:
                m.etat["noms"][ident] = nom
            else:
                m.etat["noms"].pop(ident, None)
            m.etat["quotas"][ident] = {"mo": max(float(mo or 0), 0), "actif": bool(actif)}
            m.alertes = {a for a in m.alertes if a[1] != ident}
            m.sauver()

    def periode(self, p):
        m = self._m
        with m.verrou:
            m.etat["periode"] = p
            m.alertes.clear()
            m.premiere = True
            m.sauver()

    def theme(self, t):
        self._m.etat["theme"] = t

    def historique(self):
        m = self._m
        with m.verrou:
            sortie = []
            for j in sorted(m.etat["jours"], reverse=True)[:14]:
                lignes = [{"nom": m.nom(i), "recu": v["recu"], "envoye": v["envoye"]}
                          for i, v in m.etat["jours"][j].items()]
                lignes.sort(key=lambda x: x["recu"] + x["envoye"], reverse=True)
                sortie.append({"date": j, "total": sum(x["recu"] + x["envoye"] for x in lignes),
                               "appareils": lignes})
            return sortie


if __name__ == "__main__":
    moteur = Moteur()
    fenetre = webview.create_window("Pulse", ressource("ui", "index.html"), js_api=Api(moteur),
                                    width=1180, height=760, min_size=(960, 640))
    fenetre.events.closed += moteur.fermer
    webview.start()
