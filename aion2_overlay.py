"""
HealthMeter – Gruppen-HP-Overlay für Aion 2 (Npcap, nur passives Mitlesen)

Liest den Datenverkehr vom Spielserver zum Client mit und zeigt die HP
deiner Gruppenmitglieder in einem kleinen Fenster, das immer im Vordergrund bleibt.

Protokoll (selbst ermittelt, kann sich mit Patches ändern):
  Nachricht   = varint L | opcode u16 | daten   (Gesamtlänge = len(varint) + L - 4)
  0xFFFF      = Bündel: u32 Originalgröße + LZ4-Block mit weiteren Nachrichten
  0x921B      = Gruppenmitglied: entity, HP aktuell, HP max (varints), ...
  0x8D00      = Werte-Update: entity, maske; maske&1: n*(typ u8, u32); maske&2: n*(typ u8, i64), typ 0 = HP
  0x3645      = Spieler-Spawn: entity, ..., 0x07 | u8 länge | name | u32 klasse
  0x9200      = Gruppen-Info: u32 entity | 4 bytes | 0x24 | UUID (36) | 8 bytes char-id | u8 länge | name
  (0x8A33 / 0x921C enthalten den LEGIONS-namen, nicht den Charakternamen!)

Start:  python aion2_overlay.py
        python aion2_overlay.py --replay aufnahmen\\...\\game.pcap   (Test mit Aufnahme)
Bedienung: Fenster mit linker Maustaste verschieben, Rechtsklick = Menü.
"""

import argparse
import ctypes
import json
import os
import re
import struct
import sys
import threading
import time
import tkinter as tk
import subprocess
import urllib.request
import webbrowser
from tkinter import messagebox, simpledialog

APP_NAME = "HealthMeter"
APP_VERSION = "4.0"
UPDATE_REPO = "dennishardt/aion-overlay"      # GitHub-Projekt mit den Releases
UPDATE_ASSET = "HealthMeter.exe"
UPDATE_ASSET_OLD = "Aion2-Gruppen-HP.exe"     # Name bis Version 3.5

# Als .exe ohne Konsole gibt es kein stdout/stderr – scapy schreibt aber dorthin.
if sys.stdout is None:
    sys.stdout = open(os.devnull, "w")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w")


def error_box(title, text):
    r = tk.Tk(); r.withdraw()
    messagebox.showerror(title, text, parent=r)
    r.destroy()


try:
    import psutil
    from scapy.all import AsyncSniffer, PcapReader, conf
    from scapy.layers.inet import IP, TCP
except ImportError as e:
    error_box(APP_NAME, f"Fehlendes Paket: {e}\n\n"
                        "Bitte ausführen:\npython -m pip install --user scapy psutil")
    sys.exit(1)

CONFIG_DIR = os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), "Aion2GruppenHP")
CONFIG_PATH = os.path.join(CONFIG_DIR, "config.json")
NPCAP_DLL = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Npcap", "wpcap.dll")


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def restart_as_admin():
    if getattr(sys, "frozen", False):
        exe, params = sys.executable, " ".join(f'"{a}"' for a in sys.argv[1:])
    else:
        exe, params = sys.executable, " ".join(f'"{a}"' for a in sys.argv)
    ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)

OP_BUNDLE = 0xFFFF
OP_PARTY = 0x921B
OP_STATS = 0x8D00
OP_SPAWN = 0x3645
OP_PARTY_INFO = 0x9200
OP_EFFECT_ADD = 0x382A        # Effekt auf Ziel: entity | 01 | flags | slot | skill u32 | dauer ms u32 | ...
OP_EFFECT_UPD = 0x382B        # Effekt auffrischen: entity | flags | slot | (wie oben)
OP_EFFECT_DEL = 0x382C        # Effekte entfernen: entity | n | n * (typ | slot | grund [| entity + 8 bytes])
RE_PARTY_INFO = re.compile(rb'(.{4}).{4}\x24[0-9A-Fa-f-]{36}.{8}', re.S)
OP_SELF_INFO = 0x3633         # eigener Charakter: entity | 5 bytes | länge | name | server u16 | klasse u32
OP_TICK = 0x3805              # Effekt-Tick: ziel | art | quelle | slot | ... ; art 0x0A = Schaden (DoT)
TICK_DAMAGE = 0x0A
DEBUFF_MIN_MS = 1500
DEBUFF_MAX_MS = 600_000
# Klasse: 4 Kennungen je Klasse (Volk/Geschlecht) -> (kennung - 1) // 4
CLASS_BY_CODE = {1: "glad", 2: "temp", 3: "rang", 4: "assa", 5: "elem", 6: "sorc",
                 7: "cler", 8: "chan", 11: "braw"}
# Ersatzweise aus der Fähigkeit: die ersten beiden Ziffern der 9-stelligen ID
CLASS_BY_SKILL = {11: "glad", 12: "temp", 13: "assa", 14: "rang", 15: "sorc", 16: "elem",
                  17: "cler", 18: "chan", 19: "braw"}
DOT_HOLD = 3.0                # DoT ohne bekannte Dauer: so lange nach dem letzten Tick anzeigen


# --------------------------------------------------------------------------- #
#  Auto-Update über GitHub-Releases
# --------------------------------------------------------------------------- #

def _vtuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", str(v))[:3]) or (0,)


class Updater:
    """Prüft das neueste GitHub-Release und tauscht die laufende .exe aus."""

    def __init__(self):
        self.api = os.environ.get("A2HP_UPDATE_URL") or \
            f"https://api.github.com/repos/{UPDATE_REPO}/releases/latest"
        self.page = f"https://github.com/{UPDATE_REPO}/releases/latest"

    @property
    def enabled(self):
        return bool(os.environ.get("A2HP_UPDATE_URL")) or not UPDATE_REPO.startswith("OWNER/")

    @property
    def can_install(self):
        return getattr(sys, "frozen", False)

    def _get(self, url, timeout=10):
        req = urllib.request.Request(url, headers={"User-Agent": "HealthMeter-Updater",
                                                   "Accept": "application/vnd.github+json"})
        return urllib.request.urlopen(req, timeout=timeout)

    def check(self):
        """Gibt Infos zur neueren Version zurück oder None."""
        with self._get(self.api) as r:
            data = json.load(r)
        tag = data.get("tag_name", "")
        if _vtuple(tag) <= _vtuple(APP_VERSION):
            return None
        assets = {a.get("name"): a for a in data.get("assets", [])}
        asset = assets.get(UPDATE_ASSET) or assets.get(UPDATE_ASSET_OLD)
        if asset is None:
            return None
        return {"version": tag.lstrip("vV"), "url": asset["browser_download_url"],
                "size": asset.get("size"), "notes": (data.get("body") or "").strip(),
                "page": data.get("html_url") or self.page}

    def install(self, info, progress=None):
        """Lädt die neue .exe und tauscht sie gegen die laufende aus (die läuft bis zum Neustart weiter)."""
        exe = sys.executable
        new, old = exe + ".new", exe + ".old"
        with self._get(info["url"], timeout=30) as r, open(new, "wb") as f:
            total = info.get("size") or int(r.headers.get("Content-Length") or 0)
            done = 0
            while True:
                chunk = r.read(256 * 1024)
                if not chunk:
                    break
                f.write(chunk)
                done += len(chunk)
                if progress and total:
                    progress(done / total)
        with open(new, "rb") as f:
            ok = f.read(2) == b"MZ"
        if not ok or (info.get("size") and os.path.getsize(new) != info["size"]):
            os.remove(new)
            raise RuntimeError("Download unvollständig oder beschädigt")
        if os.path.exists(old):
            os.remove(old)
        os.replace(exe, old)            # laufende .exe darf umbenannt werden
        try:
            os.replace(new, exe)
        except OSError:
            os.replace(old, exe)
            raise
        return exe

    @staticmethod
    def relaunch(exe):
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("_PYI") and k != "_MEIPASS2"}
        env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
        subprocess.Popen([exe] + sys.argv[1:], env=env, close_fds=True,
                         creationflags=0x00000008 | 0x00000200)   # DETACHED | NEW_PROCESS_GROUP

    @staticmethod
    def cleanup_old():
        """Alte .exe vom letzten Update entfernen (kann kurz noch gesperrt sein)."""
        if not getattr(sys, "frozen", False):
            return
        old = sys.executable + ".old"

        def run():
            for _ in range(30):
                if not os.path.exists(old):
                    return
                try:
                    os.remove(old)
                    return
                except OSError:
                    time.sleep(1)
        threading.Thread(target=run, daemon=True).start()


# --------------------------------------------------------------------------- #
#  Protokoll
# --------------------------------------------------------------------------- #

def varint(b, i):
    v = 0; s = 0
    while True:
        c = b[i]; i += 1
        v |= (c & 0x7F) << s; s += 7
        if c < 0x80:
            return v, i
        if s > 35:
            raise ValueError("varint zu lang")


def lz4_block(src, usize):
    dst = bytearray(); i = 0; n = len(src)
    while i < n:
        tok = src[i]; i += 1
        ll = tok >> 4
        if ll == 15:
            while True:
                c = src[i]; i += 1; ll += c
                if c != 255: break
        dst += src[i:i + ll]; i += ll
        if i >= n: break
        off = src[i] | (src[i + 1] << 8); i += 2
        ml = tok & 15
        if ml == 15:
            while True:
                c = src[i]; i += 1; ml += c
                if c != 255: break
        ml += 4
        st = len(dst) - off
        if off == 0 or st < 0:
            raise ValueError("LZ4-Fehler")
        if off >= ml:
            dst += dst[st:st + ml]
        else:
            for k in range(ml):
                dst.append(dst[st + k])
    if len(dst) != usize:
        raise ValueError("LZ4-Größe falsch")
    return bytes(dst)


def frame_len(b, i):
    """Gesamtlänge der Nachricht an Position i, oder None wenn unvollständig."""
    try:
        L, j = varint(b, i)
    except IndexError:
        return None
    total = (j - i) + L - 4
    if total < (j - i) + 2:
        raise ValueError("ungültige Länge")
    return total


def split_frames(b, i=0):
    """Zerlegt b ab i in (opcode, daten). Gibt (liste, rest_offset) zurück."""
    out = []
    while i < len(b):
        total = frame_len(b, i)
        if total is None or i + total > len(b):
            break
        _, j = varint(b, i)
        out.append((b[j] | (b[j + 1] << 8), b[j + 2:i + total]))
        i += total
    return out, i


def expand(op, body):
    if op == OP_BUNDLE:
        inner = lz4_block(body[4:], int.from_bytes(body[:4], "little"))
        msgs, end = split_frames(inner)
        if end != len(inner):
            raise ValueError("Bündel unvollständig")
        for m in msgs:
            yield from expand(*m)
    else:
        yield op, body


class StreamParser:
    """Setzt einen TCP-Strom (Server -> Client) zusammen und liefert Nachrichten.
    Kommt man mitten in eine Verbindung (oder fehlen Pakete), wird an der
    nächsten Segmentgrenze neu aufgesetzt."""

    MAX_LEN = 1 << 20

    def __init__(self):
        self.buf = bytearray()
        self.next_seq = None
        self.pending = {}       # seq -> payload (out of order)
        self.synced = False
        self.gap_since = None

    def feed(self, seq, payload):
        out = []
        if self.next_seq is None:
            self.next_seq = seq
        if seq < self.next_seq:
            if seq + len(payload) <= self.next_seq:
                return out
            payload = payload[self.next_seq - seq:]
            seq = self.next_seq
        if seq > self.next_seq:
            self.pending[seq] = payload
            if self.gap_since is None:
                self.gap_since = time.time()
            # Lücke zu lange offen -> überspringen und neu synchronisieren
            if time.time() - self.gap_since > 1.0 or len(self.pending) > 200:
                self.buf.clear(); self.synced = False
                self.next_seq = min(self.pending)
                self.gap_since = None
            else:
                return out
        while self.next_seq in self.pending or seq == self.next_seq:
            if seq == self.next_seq:
                data = payload; seq = -1
            else:
                data = self.pending.pop(self.next_seq)
            out += self._data(data)
            self.next_seq += len(data)
        if not self.pending:
            self.gap_since = None
        return out

    def _data(self, data):
        if not self.synced:
            # an Segmentgrenze versuchen, eine gültige Nachrichtenfolge zu lesen
            try:
                msgs, end = split_frames(data)
                ok = bool(msgs) and all(op < 0xC000 or op == OP_BUNDLE for op, _ in msgs)
                if ok and (end == len(data) or frame_len(data, end) is not None):
                    self.synced = True
                    self.buf = bytearray()
                else:
                    return []
            except Exception:
                return []
        self.buf += data
        out = []
        try:
            msgs, end = split_frames(self.buf)
            if end < len(self.buf):
                t = frame_len(self.buf, end)
                if t is not None and t > self.MAX_LEN:
                    raise ValueError("zu groß")
            del self.buf[:end]
            for op, body in msgs:
                try:
                    out.extend(expand(op, body))
                except Exception:
                    pass
        except Exception:
            self.buf.clear(); self.synced = False
        return out


# --------------------------------------------------------------------------- #
#  Gruppenzustand
# --------------------------------------------------------------------------- #

class Member:
    def __init__(self, eid, order, is_self=False):
        self.eid = eid
        self.order = order
        self.is_self = is_self
        self.name = None
        self.hp = None             # None = noch unbekannt (nicht "tot"!)
        self.max_hp = 0
        self.last_update = time.time()
        self.last_drop = 0.0       # Zeitpunkt des letzten deutlichen HP-Verlusts
        self.drop_amount = 0
        self.died_at = 0.0
        self.effects = {}          # slot -> [skill, ende, verursacher]  (Effekte von Gegnern)
        self.dots = {}             # slot -> [ende, dauer_bekannt]       (nachweislich tickender Schaden)


class PartyState:
    SELF_MIN_STATS = 3             # so viele eigene Werte-Updates (in SELF_WINDOW s), bis "ich" feststeht
    SELF_WINDOW = 10.0

    def __init__(self):
        self.lock = threading.Lock()
        self.members = {}
        self.names = {}            # entity -> name (auch für noch-nicht-Mitglieder)
        self.classes = {}          # entity -> Klasse (Schlüssel aus CLASS_ICONS)
        self.custom_names = {}     # vom Nutzer vergeben
        self.messages = 0
        self.last_msg = 0.0
        self._clear_ids()

    def _clear_ids(self):
        self.self_eid = None
        self.recent_stats = {}     # entity -> Zeitpunkte eigener Werte-Updates (nur "ich" bekommt sie)
        self.seen_hp = {}          # entity -> [hp, max_hp] für noch nicht zugeordnete Entities

    def handle(self, op, b, now):
        with self.lock:
            self.messages += 1
            self.last_msg = now
            try:
                if op == OP_PARTY:
                    e, i = varint(b, 0); cur, i = varint(b, i); mx, i = varint(b, i)
                    m = self.members.get(e)
                    if m is None:
                        if e == self.self_eid:
                            return
                        order = 1 + sum(1 for x in self.members.values() if not x.is_self)
                        m = self.members[e] = Member(e, order)
                        m.name = self.names.get(e)
                    m.max_hp = mx
                    self._set_hp(m, cur, now)
                elif op == OP_STATS:
                    self._stats(b, now)
                elif op == OP_SPAWN:
                    # entity | wenige Bytes | 0x07 | Länge | Name | u32 Level
                    e, i = varint(b, 0)
                    for k in range(i, min(i + 16, len(b) - 3)):
                        if b[k] == 0x07:
                            name = self._read_name(b, k + 1, need_level=True)
                            if name:
                                self._set_name(e, name)
                                self._set_class(e, b, k + 2 + b[k + 1])
                                break
                elif op == OP_PARTY_INFO:
                    for m in RE_PARTY_INFO.finditer(b):
                        e = int.from_bytes(m.group(1), "little")
                        name = self._read_name(b, m.end())
                        if name:
                            self._set_name(e, name)
                            self._set_class(e, b, m.end() + 1 + b[m.end()])
                elif op == OP_SELF_INFO:
                    e, i = varint(b, 0)
                    if self._read_name(b, i + 5):
                        self._set_class(e, b, i + 8 + b[i + 5])
                elif op in (OP_EFFECT_ADD, OP_EFFECT_UPD):
                    self._effect_add(op, b, now)
                elif op == OP_EFFECT_DEL:
                    self._effect_del(b)
                elif op == OP_TICK:
                    self._tick(b, now)
            except (IndexError, ValueError, struct.error):
                pass

    # --- Effekte (Buffs/Debuffs) ---
    def _effect_add(self, op, b, now):
        e, i = varint(b, 0)
        i += 2 if op == OP_EFFECT_ADD else 1
        slot, i = varint(b, i)
        skill, dur = struct.unpack_from("<II", b, i)
        caster, _ = varint(b, i + 20)
        if caster in self.members and caster not in self.classes:
            cls = CLASS_BY_SKILL.get(skill // 10_000_000)
            if cls:
                self.classes[caster] = cls
        m = self.members.get(e)
        if m is None:
            return
        if caster == e or caster in self.members or not DEBUFF_MIN_MS <= dur <= DEBUFF_MAX_MS:
            m.effects.pop(slot, None)
            return
        end = now + dur / 1000.0
        m.effects[slot] = [skill, end, caster]
        if slot in m.dots:                      # aufgefrischter DoT: neue Restzeit
            m.dots[slot] = [end, True]

    def _tick(self, b, now):
        """0x3805 Art 0x0A: Schadens-Tick eines Effekts = Schaden über Zeit."""
        e, i = varint(b, 0)
        m = self.members.get(e)
        if m is None or b[i] != TICK_DAMAGE:
            return
        src, i = varint(b, i + 1)
        slot, i = varint(b, i)
        if src == e or src in self.members:
            return
        eff = m.effects.get(slot)
        if eff is not None and eff[1] > now:
            m.dots[slot] = [eff[1], True]
        else:
            m.dots[slot] = [now + DOT_HOLD, False]

    def _effect_del(self, b):
        e, i = varint(b, 0)
        m = self.members.get(e)
        if m is None or not (m.effects or m.dots):
            return
        n = b[i]; i += 1
        for _ in range(n):
            i += 1                          # typ
            slot, i = varint(b, i)
            reason = b[i]; i += 1
            m.effects.pop(slot, None)
            m.dots.pop(slot, None)
            if reason == 0x0B:              # von jemandem entfernt: entity + 8 bytes
                _, i = varint(b, i)
                i += 8

    def _stats(self, b, now):
        # entity | maske; maske&1: n*(typ u8, u32); maske&2: n*(typ u8, i64) – typ 0 = HP, 7 = max HP
        e, i = varint(b, 0)
        mask = b[i]; i += 1
        if mask & 1:
            n = b[i]; i += 1 + 5 * n
            self._own_stats(e, now)
        hp = mx = None
        if mask & 2:
            n = b[i]; i += 1
            for _ in range(n):
                typ = b[i]
                val = int.from_bytes(b[i + 1:i + 9], "little", signed=True)
                i += 9
                if typ == 0:
                    hp = val
                elif typ == 7:
                    mx = val
        if hp is None and mx is None:
            return
        m = self.members.get(e)
        if m is None:
            # merken, falls sich diese Entity später als "ich" herausstellt
            if len(self.seen_hp) > 5000:
                self.seen_hp.clear()
            s = self.seen_hp.setdefault(e, [None, None])
            if hp is not None: s[0] = hp
            if mx is not None: s[1] = mx
            return
        if mx is not None and mx > 0:
            m.max_hp = mx
        if hp is not None:
            self._set_hp(m, hp, now)

    def _own_stats(self, e, now):
        """Nur der eigene Charakter bekommt Werte wie Mana. Bekommt eine neue Entity
        diese Updates (Teleport / Gebietswechsel -> neue IDs), wechselt "ich" dorthin."""
        cut = now - self.SELF_WINDOW
        rs = self.recent_stats
        lst = [t for t in rs.get(e, []) if t >= cut]
        lst.append(now)
        rs[e] = lst
        if len(rs) > 50:
            for k in [k for k, v in rs.items() if not v or v[-1] < cut]:
                del rs[k]
        if e == self.self_eid or e in self.members or len(lst) < self.SELF_MIN_STATS:
            return
        mine = [t for t in rs.get(self.self_eid, []) if t >= cut]
        # wechseln, wenn die bisherige ID verstummt ist (nicht bei gleichzeitigen Updates)
        if len(lst) > len(mine) and (not mine or now - mine[-1] > 2.0):
            self._make_self(e, now)

    def _make_self(self, e, now):
        old = self.members.pop(self.self_eid, None) if self.self_eid is not None else None
        if old is not None:
            # eigene ID hat sich geändert = Teleport/Gebietswechsel: alle IDs sind neu
            self.members.clear()
        self.self_eid = e
        m = self.members[e] = Member(e, 0, is_self=True)
        hp, mx = self.seen_hp.pop(e, [None, None])
        if mx:
            m.max_hp = mx
        elif old is not None:
            m.max_hp = old.max_hp
        if hp is not None:
            self._set_hp(m, hp, now)

    def prune(self, now, max_age=240):
        """Einträge ohne jedes Update seit max_age Sekunden entfernen (außer mir)."""
        with self.lock:
            for e in [e for e, m in self.members.items()
                      if not m.is_self and now - m.last_update > max_age]:
                del self.members[e]

    @staticmethod
    def _read_name(b, k, need_level=False):
        # Länge (u8) + UTF-8-Name, genau an Position k; optional gefolgt von u32 Level 1..99
        n = b[k]
        if not (2 <= n <= 48) or k + 1 + n > len(b):
            return None
        if need_level:
            lv = b[k + 1 + n:k + 5 + n]
            if len(lv) < 4 or not (1 <= lv[0] <= 99) or any(lv[1:]):
                return None
        try:
            s = b[k + 1:k + 1 + n].decode("utf-8")
        except UnicodeDecodeError:
            return None
        if s.isprintable() and not re.search(r"\s", s):
            return s
        return None

    def _set_name(self, e, name):
        self.names[e] = name
        if e in self.members:
            self.members[e].name = name

    def _set_class(self, e, b, k):
        cls = CLASS_BY_CODE.get((struct.unpack_from("<I", b, k)[0] - 1) // 4)
        if cls:
            self.classes[e] = cls
        else:
            self.classes.pop(e, None)      # ID neu vergeben: alte Klasse nicht behalten

    def _set_hp(self, m, hp, now):
        hp = max(0, hp)
        if hp > m.max_hp:
            # max HP unbekannt oder gestiegen (Buff) -> höchsten Wert nehmen
            m.max_hp = hp
        if m.hp is not None:
            if m.max_hp and m.hp - hp >= 0.03 * m.max_hp:
                m.last_drop = now
                m.drop_amount = m.hp - hp
            if hp == 0 and m.hp > 0:
                m.died_at = now
        m.hp = hp
        m.last_update = now

    def snapshot(self):
        """Liste von dicts, "ich" zuerst, dann Gruppenreihenfolge."""
        with self.lock:
            out = []
            now = time.time()
            for m in sorted(self.members.values(), key=lambda m: m.order):
                for d in (m.effects, m.dots):
                    for slot in [k for k, v in d.items() if v[0 if d is m.dots else 1] < now]:
                        del d[slot]             # abgelaufen
                if m.is_self:
                    name = "Ich"
                else:
                    name = self.custom_names.get(m.eid) or m.name or f"Mitglied {m.order}"
                out.append({"eid": m.eid, "name": name, "cls": self.classes.get(m.eid), "hp": m.hp, "max": m.max_hp,
                            "self": m.is_self, "last_drop": m.last_drop,
                            "drop": m.drop_amount, "updated": m.last_update,
                            "debuffs": sorted(m.dots.values())})
            return out, self.messages, self.last_msg

    def reset(self):
        # Entity-IDs werden bei Zonenwechseln neu vergeben -> alles vergessen
        with self.lock:
            self.members.clear()
            self.names.clear()
            self.classes.clear()
            self.custom_names.clear()
            self._clear_ids()


# --------------------------------------------------------------------------- #
#  Netzwerk
# --------------------------------------------------------------------------- #

class GameConnections(threading.Thread):
    """Findet die TCP-Verbindungen des Spielprozesses (ohne HTTPS/HTTP)."""

    def __init__(self, hint):
        super().__init__(daemon=True)
        self.hint = hint.lower()
        self.lock = threading.Lock()
        self.endpoints = {}        # (remote_ip, remote_port, local_port) -> zuletzt gesehen
        self.process = None

    def run(self):
        while True:
            pids = {}
            for p in psutil.process_iter(["pid", "name"]):
                n = (p.info["name"] or "")
                if self.hint in n.lower() and p.info["pid"] != os.getpid():
                    pids[p.info["pid"]] = n
            eps = set()
            if pids:
                try:
                    for c in psutil.net_connections(kind="tcp"):
                        if c.pid in pids and c.raddr and c.raddr.port not in (80, 443) \
                                and not c.raddr.ip.startswith("127."):
                            eps.add((c.raddr.ip, c.raddr.port, c.laddr.port))
                except psutil.AccessDenied:
                    pass
            now = time.time()
            with self.lock:
                for e in eps:
                    self.endpoints[e] = now
                for e in [e for e, t in self.endpoints.items() if now - t > 30]:
                    del self.endpoints[e]
                self.process = next(iter(pids.values()), None)
            time.sleep(1.0)

    def match(self, src, sport, dport):
        with self.lock:
            return (src, sport, dport) in self.endpoints

    def describe(self):
        with self.lock:
            return [f"{ip}:{port}" for ip, port, _ in self.endpoints]


class DiagRecorder:
    """Diagnose-Aufnahme: Rohdaten der Spielverbindung + was das Overlay anzeigt."""

    def __init__(self, base_dir):
        from scapy.utils import PcapWriter
        self.dir = os.path.join(base_dir, "diagnose", time.strftime("%Y-%m-%d_%H-%M-%S"))
        os.makedirs(self.dir, exist_ok=True)
        self.pcap = PcapWriter(os.path.join(self.dir, "game.pcap"), sync=False)
        self.log = open(os.path.join(self.dir, "log.jsonl"), "a", encoding="utf-8")
        self.lock = threading.Lock()
        self.notes = 0
        self.last_flush = time.time()

    def packet(self, pkt):
        with self.lock:
            if self.pcap:
                self.pcap.write(pkt)
                if time.time() - self.last_flush > 2:
                    self.pcap.flush(); self.log.flush(); self.last_flush = time.time()

    def write(self, obj):
        with self.lock:
            if self.log:
                self.log.write(json.dumps(obj, ensure_ascii=False) + "\n")

    def note(self, text):
        self.notes += 1
        self.write({"t": time.time(), "note": text})

    def close(self):
        with self.lock:
            self.pcap.flush(); self.pcap.close(); self.log.close()
            self.pcap = None; self.log = None


class Capture:
    def __init__(self, state, conns=None):
        self.state = state
        self.conns = conns
        self.parsers = {}
        self.error = None
        self.diag = None
        self.resyncs = 0

    def on_packet(self, pkt, now=None):
        try:
            if IP not in pkt or TCP not in pkt:
                return
            ip, tcp = pkt[IP], pkt[TCP]
            if self.conns is not None:
                inbound = self.conns.match(ip.src, tcp.sport, tcp.dport)
                if not inbound and not self.conns.match(ip.dst, tcp.dport, tcp.sport):
                    return
                d = self.diag
                if d is not None:
                    d.packet(pkt)
                if not inbound:
                    return
            payload = bytes(tcp.payload)
            if not payload:
                return
            key = (ip.src, tcp.sport, tcp.dport)
            p = self.parsers.get(key)
            if p is None:
                if self.parsers:
                    # neue Spielverbindung (Zonen-/Serverwechsel): IDs sind dann neu
                    self.state.reset()
                    if self.diag:
                        self.diag.write({"t": time.time(), "event": "new_stream", "key": list(key)})
                p = self.parsers[key] = StreamParser()
            was_synced = p.synced
            now = now or time.time()
            for op, body in p.feed(tcp.seq, payload):
                self.state.handle(op, body, now)
            if was_synced and not p.synced:
                self.resyncs += 1
        except Exception as e:
            self.error = repr(e)


def replay(path, cap, server, speed, stop_evt):
    """Spielt eine Aufnahme in Echtzeit (bzw. mit speed) ab."""
    first = None; start = time.time()
    for pkt in PcapReader(path):
        if stop_evt.is_set():
            return
        if IP not in pkt or TCP not in pkt:
            continue
        if server and (pkt[IP].src, pkt[TCP].sport) != server:
            continue
        t = float(pkt.time)
        if first is None:
            first = t
        delay = (t - first) / speed - (time.time() - start)
        if delay > 0:
            time.sleep(delay)
        cap.on_packet(pkt)


# --------------------------------------------------------------------------- #
#  Overlay
# --------------------------------------------------------------------------- #

# ---- Farben & Maße -------------------------------------------------------- #
KEY = "#010203"            # Transparenzfarbe (für runde Ecken)
PANEL = "#15151b"
PANEL_EDGE = "#2b2b36"
CARD = "#1d1d25"
CARD_HURT = "#2c171b"
CARD_FLASH = "#46191e"
CARD_SELF = "#1a2740"
FG = "#ececf2"
DIM = "#8b8b9a"
FAINT = "#5c5c6b"
ACCENT = "#6aa8ff"
GREEN = "#43c463"
YELLOW = "#e8b33a"
RED = "#e5484d"
GHOST = "#8a3a40"
PURPLE = "#b58cff"
PURPLE_BG = "#35264f"
BAR_BG = "#2a2a34"

WIDTH = 300
PAD = 8
HEADER_H = 30
ROW_H = 50
ROW_GAP = 6
HANDLE = 34
CRITICAL = 0.40
FONT = "Segoe UI"

# Eigene Klassen-Icons (18x18 PNG, base64)
CLASS_ICONS = {
    "glad":
        "iVBORw0KGgoAAAANSUhEUgAAABIAAAASCAYAAABWzo5XAAACt0lEQVR42n3UT2xUVRTH8e+5987Me6/TDs4UY5WYoBLE"
        "RIzCxoUSjemWuHdjEKJE9ugCcGNCoonS4IJF3biWjStDYvzDwkSCRtC0sWoUrDrQYabOezPz7rvHxTRDO6U963s/N/d3"
        "To4AHDr9RURWOyPCK1r4GVABhHuXgqhYt6zKJ8TtM1++80JPDhz7LqnWwsVSXJv1WQfVwFYlAkYEUBSLjSbJs/bn/7XN"
        "y6465U+V4vpsnq7kgBse31zGCP1BIBt4RISKC1oOLV9K6rNVXTnlFI74rBO2Q5wROpnn0ZmEl55u8GAjopN5OXfxd2d6"
        "q0HhiBNkWrXYMhJnhU7qeWQm4cM39nH/jjIAX19r0cuDROVCBJk2bFPrkbnjQyQbFAD88W9GWBenGw9TAFWwZiOys1Ym"
        "L5S4bGm2B3z2bZMksgTVYYbrkX4eSPuBoLDa24yUrNBsDzjx0c8sLadUSoY1ZwgZEbq9ghefanD+zSeYiCy7pqMtkV+X"
        "U6ZiRwg69rW1nH2hHNgzxdzxfUQVszWSOHyhG8cDIASlGjsuXb3NW/OL7NoZ8VAjwq8htzoDTpzfGtmQEapMxJZLV2+z"
        "cKM76tqfzR6vn/uJ3/5OmYzvjYwgERh4xXvl/WOPs3/3JN8vdej2Cnyh9PNAVLYbMtkEiUAIEJUN7766h+efvI+vfmxx"
        "9IPrvP3xIrsfiHnv6F7SfoFsM3XOCLfSnPozj1Xl0P66fHOtxcn5BSYiy+XrLU7OL+KMUHIyavW6RaAiToP6Ffvws681"
        "4mr9ueXmHf/D0qr59PI/knvFWaFStizc6PLLXylJxY5BqoAvJTtcyLO5u2skqs122neolBRr7r5uzHA2xvMRMbh4arRG"
        "zJULB1OS7uEi756dTEo3rTFBldGtEHQcUZCAsTfzXvcsSffwlQsH0/8BmPNe0oMyZf8AAAAASUVORK5CYII=",
    "temp":
        "iVBORw0KGgoAAAANSUhEUgAAABIAAAASCAYAAABWzo5XAAADA0lEQVR42n2UPW9cRRSGnzMz9+7uzdq7sGDHQQQiHKVB"
        "NAEUECKhwB0FokMUgMVvSBcn4gcgShQCTQhCFAiQrAgJWSmwKfh0AIVkBQYTbSwb7W72+37Mobj2ZiEWp5wzZ955zjtz"
        "BODk0krR19KzYF5Rn86hKoAIYIwA4L2iAKCIqBjXAH/R/O3OXjn33FCOL30WlarhJ0G5spD2O6j3GBFEIMk8gzhDgSi0"
        "BNagCl4VMQYXTZF0218MWvGLrlQJzgTlykLcaSXWiPOKdOOETJVaVODU0YNYEdY2ttnuDjEiRIHDqNe400rDqeoC2jrj"
        "VFhMB10vguuMUqmWQo4fnuHU/CwnjtzP3HQJgJ3eiLXft1m5fosfbjZpDWI5EFqXDrpehUV55q3LKuQYr554hBcefZBD"
        "lbwYoD1MKDhD0dnxWuP2gM+v/sX7X9dzXMAAiAipV07Oz3KoUqI9TLhS32Jp+Udeu7hKe5CgCmmmpN4zN13i2flZUq+I"
        "5Ga4PZVMlc1mn2MzFd5bq/POV9cpBZbpUoiR3EJrBK+gCjfbfTLV8S0duz57VXpxOi6IAkclCrGGu0IE+nGauyeA7qJB"
        "rnJ7mKDAgdCRqZJ5ZUJ0HAp0hsm/cmYy2RslCPDYA/dQcBbd7xRAgM4oZTJrIMeKAsvKjS26o4QnDtd4/thBWoOYcIJN"
        "0THWl782iAKL3xUze1jFwHJtq8351ToAbzx9lJlykWY/HjuTecWIcH71Bte22hQDO8Yby2VeqUYhH367wU+NFg/Xyrz7"
        "8lM8+dB9xKnHqxJYw8+NFh98s0E1Csm83t2jnD3/Y+eW16lvdzhSK/P2S49zbxRiRPhtp8vS8joi+d7JMIruiLUeVL0q"
        "RWf5s9lj8dIaH3//ByJCMbB8enWT1y+tstnsUXR7vVEVa72iO06UC65UPp10WgmizitSDCyp97x5eZ1fbrUJrOGj7zYo"
        "FxzF4M4hKKkrlYOk07qw7xjZs1hE6I7ytzVVCFDuvKv/jhH5v8EGYPOGTDZ238H2D5jKkje70LQCAAAAAElFTkSuQmCC",
    "assa":
        "iVBORw0KGgoAAAANSUhEUgAAABIAAAASCAYAAABWzo5XAAADuUlEQVR42nWUW2xURRzGfzNzdvfsvTcLBUOFYE1bNRQE"
        "0YRLCdEijRUt8mBjEzSRGNRoojUEQ9GolRCMRsMDiUaF4IVIrQ8IiYZGokgpmopCCEitvSCml223u2d7zpnxoQiuwXma"
        "l/nyze/7/n8BsGJbs62Ls61KqCaMKdO+LwwIrn+MUsogxJBv/L1yONzauf0DRyzaVh8JF4QPhmL2PenxCZypHHE7ihQS"
        "Y0yeghACbQwTTho7GCKWiJNLO0eyY9l1an7D7a+EEuHm9Oi4W112i1x7a604e+kCvvaRUuaJ+NrHkoqmJQ/g+9oM/DXo"
        "RQqiFVJgqTl1VfvRxs65U2rXQy+JNVUrKU0Uc/jMt9hWCMO0Kykk6VyGrXWbaVq8jsqZ88WBnw5JS0ijjamUAlGCb6SU"
        "Uuzrasf1Pe6rquWpFc2MZlIoqVBSMZpJsXn5o6ytXoXre+w72Y6QQuAbKRAlqryuutUAQRXg1B+ncbwcd89bRM2N1Yxm"
        "UvzYf5qcl6OxZg3PrNwIwFtH32P/yQ6Sdhx9haP1DwNtNCWxIj7qOkhZcgaP3NHA86ufoHekH2MMLas3AbC/u4MPT3xO"
        "SawIX/vXGC57c31eNFJIsq5DW0MLtTffxVgmhQEKI0k6z//AC+2vEw7YaKPzEpV58SJwfY+s67ClYwddfT0URJIURpJ0"
        "9/3Mi1+0kXUdXO0h/lMz+e94p3yXWclSnq19jFgommfd0z7JcILnVj3OrEQpU76LENfErLzKYlBS0bhgDffftpriaCHj"
        "ThpjDHfetIBPNr6D1pqvfj0KmOs70kYTDUboGTjDzm/2UBwtBODlQ2/z2pF3AUjacXZ+vYeegbNEgpE8TldhTxdukvKi"
        "2eze8CoGw+WJYWYkSrCkone4n9kFM5FCsunjLfw+MkAsFL0qpsrrqlsFAk/7lMZL2PXgVsqSM3j6QCvvH/+UOYWz6B3u"
        "p6WjjZ6Bs2xYWM+S8gUc+62byVwGJaY/pebUVW22LMtOZcZ5eGG9uLdyOVu+3MGxC13EQlEOn+mk8/wJkuEYF4f76Rsd"
        "ZH3NWkYyYxy/eMpEwxHja39YLNvV2BaIh1uc8Uk3Fopaswtmil+GzhEOhNBmGj4wPcRCkHVzVJdVMDB2yaRzk56diAbc"
        "iewb6oal876TUiy245GKrJMVQ6nLhIP21RVijLl2BwLKYnDsTzRGhOMRNZV2jmRTzpNqqPOcO3fp4gNewAkopeYGlBW7"
        "8vB/F1swEDRSqUHP9Xar0cim77d/lv0bsuedAojCYX8AAAAASUVORK5CYII=",
    "rang":
        "iVBORw0KGgoAAAANSUhEUgAAABIAAAASCAYAAABWzo5XAAADNElEQVR42q2US2hdVRSGv7X3Ofe8ctOQNNLLLcUm9oli"
        "HymROhARqlCjJBMHCkUo1jqwA+3MQcGZr0nBqNiK2OpE48BEsCBWCka0tbEtoiBtrY80Jq3xpvd9zl4Oktw0kKEL9myv"
        "b69/rX8vAdj33gNhl6seQXgqy7SAIiCimiFiMWJwmrEQiqDWyiTKiRsmOvL+01/X5Jm3d8aRmE+jvLenVs5QpwhC5lJ8"
        "L6CR1mimdeKg/XYYYoQwsVTn0lNVdYP2/oHiy3F7bl91Lm3iMCIimUuJgjYOD52kb8MjzN6a4s+bv5CzYQuEQ9OGS6O8"
        "v1HrzrP9jxU/yjIX4rAIAiBiyFzKjt49rF9zL/2bBgj8mEu/ncG3uYWSEBSTZU5VZYu9b6D4CvNqZPExI5ZKvcTa7s18"
        "8cO7BH7M7i2DiAiXrp0h8CNUdREmArFhxVBEDKGfMFP6g6OjB7h8fYK9fQdZ172VWqOMNd6yjBZIxGCMXXYUJQlWoaqM"
        "jL8BwN6+g2SuSa25HGYWBVfrc5QqNyiVZyiVZ/i3PE0jrTFbmaaRVrl49TS/Tp5jW89DHB46wbrurcyW/0ZRADwRQ71Z"
        "4dFdz1Hs2ki9WcEaj9Q16S1spytfpFybRdXRkdwBKHcVdvLi4Ad8deEkY2eHUXV4S11R8nEXbdqJMQbnMkI/oSPpJsol"
        "qCqBH6OAANZYcl6w5KtD7+xSEGqNWzhNAcGIoVwrsf/h1zh98UOuTl0A4KUnRugt7ODy9QlGxl/n59+/JYk6EMxiRUoU"
        "5FvzN2Iw4uHZgHzUiWdzbCr201PYzsSVL3nr8+cxxtKerMa5DNDbpKlbaNuCcTXDiFCplxAxDO1+AUEY+34YYyxRro3M"
        "pa373so+ElQdtWaZ1e1rebz/ED1rtjF2dphr0z+RhKuWQQA8hRlj6dR0yd1OM6Igz53dd/PgPU8CcOr8cUa/e5M4l1+Q"
        "Mz8h8VCXcdOgeiyMfYOQoqggOJcR+BFJ2MGVqR85+tkBPvnmVUI/bvkGRRHSMPYNqsf+vzVybnSyuXlow8dBo+GLYb0q"
        "bfNfxopzKcZ45LxwpcX2V9bU4X+8+Nnj+8er/wGu2XgapnZH+wAAAABJRU5ErkJggg==",
    "sorc":
        "iVBORw0KGgoAAAANSUhEUgAAABIAAAASCAYAAABWzo5XAAADCElEQVR42o2Uz2tcVRTHP+e+H/Pe/J7MTGMSHW1DWyiJ"
        "oKDioosohIoiCOJChSLdWBC3LsS27nTjPyAoggt3guDGoEF0Z4TSFlcKmgaKjjNNZtJ5M+/HPS7eNJ2RCp7dPdzzvd/z"
        "Ped+BeDy+e2gaY9dAV63Nl1SVADhbuj8SRA1xr0FfN4zf115/7ONsVx+YadYr3pfloP65igeYDVjNlTBOAKqqN7LG3Eo"
        "+lUOx/vf7A+Sl0yt5l4qB/XN4bifWE11FkQEbKY8+8YKxZpLluoRM6upDsf9pBzUN2s195IRuBDFQyuCm5dOXzTCZJRx"
        "4vEqaxtNGksBWarI0RUREdwoHlqBCwZoZZqaWZC8JcU4wpMvLoLCw+sV0thizDznvJbWXHq2pTRWmg8GPLBaRIHTT9dp"
        "LBWYjLJcs3/FfYGMIyQTy0NnyjieYDOl2vZ5+d1VijWPOMoQ8z+AkonFDw3rzzRRzRmqVdqdkFfeW6XU8MgSnRPjCEim"
        "4p59dZmlkyU66xUWTxQRyRmK5MxanZDnLnZIE53dLdwjca3ih4YzZxucfKJGdJgC8PfumOvbPTbOr+TMFJZPl6g0PaJB"
        "inEFdMpIjBCPLZ21CkHJodr2WTxeJEuVrY9v8uMXt/j96gAxgmaKHzosnyqRTCxm2l8ONB235xvECFmqZKny3Sd77N4Y"
        "Um64fPvpHuM7GWJkbrpzGlmrFEKHX3cO6O5GGAODbsz17R5h1cW4hsN+SjRIAaW7G/HbzgF+6GCtzottHCGOLNe2eogR"
        "Ki2P8oLHnf2E0UFCseZSO+YjRri21SOO7Nw+OeceffMtR9zA2gzHM9LbG1OqebQ7IaeeqjPsJyysBDz/9iMUQodffrjN"
        "T1/9efcjqyOeKrYnH7129YNKofHOcNxPRHBVReIoo90Jeexci7WNJsYIN77v8fPXXbp/RPihg4iqKmklWPCGk9sf3rOR"
        "sL45muQ2Yky+2ZMoo7kSIAZ6N8f4oYNXMFiruY0UqhxGuY3IfxmbCCJTQACvYFCrqN7f2P4BUohbfQ2jr+kAAAAASUVO"
        "RK5CYII=",
    "elem":
        "iVBORw0KGgoAAAANSUhEUgAAABIAAAASCAYAAABWzo5XAAAC8klEQVR42q2UTWhdRRTHf2dm7r2vL+8jL20wVls0IVoT"
        "K4UoigjqJgoVxLVB0LrQjS7dlZKlS1FwUxUJ4kaEgCjZSHFRRFKFNv0wsYqVNDWa5H0kvnfvnTkuXsyHrwsXHhiYzfn9"
        "z/+cMyMAXz/5YSGvHTxjhKk8+DsVFUC4fagg6oy9GZQZt/7nmafPvdyW2edmi7H1n1eT8mQzbRE08F/CiKEcl6h3mnOp"
        "ty+YyOSnq3FlcqNdz7x67cmQ3SNWECMg4NVrPW1k1aQyGZn8tEP0VCtrBQQnyI4dMd1ryLcrVMj+ykAVk1iMEcnS3LVo"
        "BURPOUEOefXInpaIEfJ2Dl5JBgqoKmINdz9zD3c8epi+I2WMM9z46mdZ+vSKmMgccj1OjJBv5VRGqoxOjdN/bAACSGSI"
        "yzF/fH+LlW9+wxUjRqfG+P27m9SvreH+DfGppzxc5bG3n8L1RftEOuttFt69wMr5ZcZfPwGqdNbbiDN7QNvOskbKsVeO"
        "4/oiQhYwznRbFJSkVuD+Vx+iMFjkwTcmWJxZYGu5RVxNtkH/QFopY6+dYHBiCA2KicyujhVQGJwYYujxu/j1i+v8+PEC"
        "UTlGve5WlG9mHH/zYY6eHMZ3PDa2vZuoio0tS59c4dpHF/dZN2KFrJly30vjHD05zLdvnWN1fgUE1Ctod/QhC4gRVudX"
        "uPz+D0SleGctAJzveIqHS4y+OMald+b5ZXaJ9uoWtQcOktQKu4qRId/MuPrBRaLKfgiA0zx0E0SojNR4ZPoJKiP9JP0F"
        "0kaKZgEMbFxdY3Fmgeb1Oq7o0LD/ETh7wNH4aYPFmcscefZeQh7YvNHk0nsXuHV+GfUBEaGz1gYrt4UAyJfPf7bqxA20"
        "N9viYishKKHjQQR3wO1MdO8a7DQfVSdOc83XDCpnS3HJRH1RjhO1iSWuJsTVGHHSfahW0KA9EJS8FJUMKmdNFtx0vdOY"
        "q8aVyIoVtKu6d2L0OsGKlf5CNaqnjbksuGn5vz62vwEMVFgpej5CgQAAAABJRU5ErkJggg==",
    "cler":
        "iVBORw0KGgoAAAANSUhEUgAAABIAAAASCAYAAABWzo5XAAACTElEQVR42q2UvWtUURDFfzP37mY3z41ZWAliEaJWyQoB"
        "i6iN2KSUTW8j+RPEQgIhjVqIf4CC2Fglir2N2BgCFgmCVSCkkmBgJc/9cPe9OxbvZT8IdpnqMXPnzNxzzrsC8PntbKkS"
        "LmwgPEhSu2yGAIIomAGACFgAMBHMO/mJ8S7WPxv3Hh525durm5N96Xycrrjlk1YghGFjSLqIKABmAfWlAbCqMBUpv+P0"
        "U8HKK9qjvV6tuOVmnPTTND8lSki6RLV56o1N6o1NotoCIelCDpymZs046VcrbrlHe10RWY3bacDEiyCcRkiZu7NGZWaR"
        "yswic7efYCEdlEUQTHzcTgMiq16glqQZBaMh6hAtYBkvuIkp1BWHnOVgSYoI1PxIZ/5hiCgBsNAbcISFrFMUI8Dp8vkg"
        "PyS2kx/OGkO/hY1Mx0KW0/5QQdGBAF5ESZMOUW2e2aXHqC9jIQGMqLYwwClVr1FvbOXLe0LS4XDnBa3jHzhfxhsGCNfv"
        "PiO6VOd/4QoRF6/cGssVSlX2PqxgGMo5hc8UN/a/rDG79AhfquZEGuXpq7hClHGWdGg39we1pNvkcOdlJg6CbL+et1MX"
        "YwFRnxmy3+JGY4up/DqtX9/Ze38f0SJgGY+jZOf+R305m2UGooj2zqwvWhwAqZvAzsifJ4ZiZ14SVxwYEnG5dSzbaNQa"
        "gBoce0cwY6xiIcVCPwMUJf17Qkh6Y7+AGeYdweBYMXtTmXSKWDIGpo6Dr0+Jj3aJj3Y52H6OqBsDQSypTDrF7M25PSNy"
        "Xg/bP5bRPnh17Eu3AAAAAElFTkSuQmCC",
    "chan":
        "iVBORw0KGgoAAAANSUhEUgAAABIAAAASCAYAAABWzo5XAAADD0lEQVR42n2UT2hcVRTGf+feOzNvpiSTJtE2CTQyjHFT"
        "CkFC3WgNFBfNKnFRxD8tFkSE2l1pd01dduHaRRei4Mr6DzfFaK0oYhWhJVGoGyk42GZmMs28yZu8d+/pYjpD01a/1eU7"
        "93ycc+65nwB8d2w6Ko4NnxPR1zLPhIIAIsYS0i4AJldAgwdQAXWWmqp8vFW/e27+w78T+fKtZ0tju7qflSP30t3EE1Tp"
        "wycxhdEJALqNGjbaNYgZEYYjSyvJLtfjwqJ95/nx90aK7lhzK00VjIAghrC9xfTCuzzzxgUmX3gVk4/Y+PMnxOUBJYAm"
        "mc9GirkZJHMG1RObSRZAnDFWxFh8ElOeOcj0wilcqYwrlZleOEV55iA+iRFjMcYKiNtMsoDqCSOi4x5jCF7SuAkoaKC0"
        "pwJA8CnqM4AepwFQ0rgJwYvHGBEdN2DQNKGyeIap+eOoKiFNaKxewSdtjM0h1pFtbdJYvUJIE1SVqfnjVBbPoGkCGIxY"
        "i+92yDotqkeXmT19iX1HTpK2N/j9wsuk7QYh2+b6+6+QbjbYd+Qks6cvUT26TNZp4bsdxFoMISD5iPqNlV75e6tUls4y"
        "t7xCcXyaZP0WWbxBaeJp5pa/pbJ0ltLeKgD1GytIPoIQMKoBm4uIazdprl0dPG9++AlG97+IakCDZ3T/IfLlJwfx5tpV"
        "4tpNbC5CNeB6tCAIqx+8zdiBw0weep1ydQ4NAVRBtXcGWn9d45/vP6J+/RtEDL3d1b6QghhEDHd+/Yo7v33NnueWEOMY"
        "euoA4nK0b63R/ONHbl/7AoLHRkMMcqEv9ABRKqMa+PfnT9EQmDr8JiYfUfvhE3y3jSuNICL97zKA4yH0L7hSGb+dDFoz"
        "+SJiba9NDQ+nYfgPaPD3l29APFLFDiFV1q0QtN/bTjnUZ4+t4P4w1ApBlXWDyMWhyBnQbIeYKsbmKeyexA0Gu1MENBuK"
        "nEHkomt28ueNdGd3F3M7bUQEzVJu//I5qOK7MSZX6M0MsCIyHLlcK8kuNzuF8/J/xgaKT2JAHvSixxrbPSxNhVUJqFq0"
        "AAAAAElFTkSuQmCC",
    "braw":
        "iVBORw0KGgoAAAANSUhEUgAAABIAAAASCAYAAABWzo5XAAACyElEQVR42o2UzWsdVRjGf++5587MzddN6m2xYIVUe28q"
        "EtoGrYgQXOjGD3AjglIX3bnQhQu3LcWdC/+BLpQqqAshVCzZlGoL4koXLkvrRwlBTWKddu7M+XhdTO7Em6bQAwMDM/Oc"
        "5zzvbx4BuLy8nPmMMwZ5y0c9qCDU115LBdQaWYvoBTvkzPNXrgxlZWlpIpmb+rqbtl/813miKg+yjAjTbcs/pVutNvPX"
        "Wqee7J+bTdtvb5WVUzDGmMaJGAPbws29CGIMUVWHPvjZNOm7xFoDejp3PiJiRUR8UaAhgAi+KBoHvihABA0BXxSIiCBi"
        "c+cj6GkjSC+oGgFR5+j2B9hOh1hVdAcLTVTdwQKxqrCdDt3+AHUOAam/lZ4FkFYLd/s286+/wRPvvc/6te/Jb97gsTdP"
        "8fs3KwjCIy+9wvXPPmV6/jAHnn2OXz7+iJtffUF7ZgYNAduMIga6/QUApucPk87NATA7OEqMEYDeUyexkxMA7Fs8xo0v"
        "P2+Obv8/CXcnB1X83bu4PEdDwOU5oSpBlVAUyPYoYlWOEbIjJEIr64AIM48fAY7UOx873rwyt7gIIY5GOobDjlCMqEZC"
        "WXL9wieYdntbXwhlyaGXX6Xz8EGUWkh38WbHmVXUe+789muNgDFNfrGq6ueqiGrN1X2FYsROTnL87If3J3rktNVqYN0R"
        "UsWkGbdWL9F7+hlMkhCK4djfNnJgrEVj5I+LK5gk2SH/0gvLOgo7ViUmSZk89CgPnVgCrTOq94ogQrG2xp8//kAsS0ya"
        "NkJW0b+smH1eVWxnQsrNTbL9Bzj6zrt7Hm392lVurX5L1ttPcE6tiHqNGxbk/FTbfrBVOhdDsK00lXLjb9avflcHO3IU"
        "I2IMGz//RCvLiCEoip9KbHurcuf3rBENgVAOd3kRQDHWYtIMA2M1InsWm4iImF3FpoCgGlVU7ym2/wCz1V1OEcEevQAA"
        "AABJRU5ErkJggg==",
}

DEFAULTS = {"mode": "warn", "threshold": 0.90, "linger": 2.0,
            "show_self": True, "alpha": 0.92, "only_in_game": True, "auto_update": True,
            "warn_debuff": True}


def hp_color(frac):
    if frac > 0.6:
        return GREEN
    if frac > CRITICAL:
        return YELLOW
    return RED


def fmt(n):
    return f"{n:,}".replace(",", ".")


def rrect(c, x0, y0, x1, y1, r, **kw):
    """Abgerundetes Rechteck auf einem Tk-Canvas."""
    r = max(0, min(r, (x1 - x0) / 2, (y1 - y0) / 2))
    if r < 1:
        return c.create_rectangle(x0, y0, x1, y1, outline=kw.pop("outline", ""), **kw)
    pts = [x0 + r, y0, x1 - r, y0, x1, y0, x1, y0 + r, x1, y1 - r, x1, y1,
           x1 - r, y1, x0 + r, y1, x0, y1, x0, y1 - r, x0, y0 + r, x0, y0]
    kw.setdefault("outline", "")
    return c.create_polygon(pts, smooth=True, splinesteps=12, **kw)


class ForegroundWatch:
    """Prüft, ob gerade Aion 2 (oder diese App selbst) das aktive Fenster ist."""

    def __init__(self, hint):
        self.hint = hint.lower()
        self.pids = set()
        self.last_scan = 0.0
        self.own = os.getpid()

    def _game_pids(self):
        now = time.time()
        if now - self.last_scan > 3:
            self.last_scan = now
            pids = set()
            for p in psutil.process_iter(["pid", "name"]):
                n = (p.info["name"] or "").lower()
                if self.hint in n and p.info["pid"] != self.own:
                    pids.add(p.info["pid"])
            self.pids = pids
        return self.pids

    def state(self):
        """'game', 'self' oder 'other'."""
        try:
            hwnd = ctypes.windll.user32.GetForegroundWindow()
            pid = ctypes.c_ulong()
            ctypes.windll.user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            pid = pid.value
        except Exception:
            return "game"
        if pid == self.own:
            return "self"
        return "game" if pid in self._game_pids() else "other"


class Overlay:
    def __init__(self, state, status_fn, cfg, cap=None, diag_dir=None, fg_watch=None):
        self.state = state
        self.status_fn = status_fn
        self.cfg = cfg
        for k, v in DEFAULTS.items():
            cfg.setdefault(k, v)
        cfg.pop("sound", None)
        self.cap = cap
        self.diag_dir = diag_dir
        self.last_diag_log = 0.0
        self.alarm_until = {}      # eid -> sichtbar bis
        self.disp = {}             # eid -> angezeigter Anteil (animiert)
        self.ghost = {}            # eid -> [Anteil, gehalten bis] – "Schadens-Nachlauf"
        self.preview_until = 0.0
        self.rows = []             # (y0, y1, eid, name, is_self)
        self.gear_box = None
        self.settings = None
        self.fg_watch = fg_watch
        self.hidden = False
        self.last_fg_check = 0.0
        self.updater = Updater()
        self.update_info = None
        self.update_offered = False
        self.updating = False
        self.relaunch_exe = None

        self.root = tk.Tk()
        self.root.title(APP_NAME)
        self.ico = os.path.join(getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__))), "app.ico")
        if os.path.exists(self.ico):
            try:
                self.root.iconbitmap(default=self.ico)
            except tk.TclError:
                pass
        self.root.overrideredirect(True)
        self.root.attributes("-topmost", True)
        self.root.attributes("-alpha", cfg["alpha"])
        try:
            self.root.attributes("-transparentcolor", KEY)
        except tk.TclError:
            pass
        self.root.configure(bg=KEY)
        x, y = cfg.get("x", 60), cfg.get("y", 300)
        self.size = (HANDLE, HANDLE)
        self.root.geometry(f"{HANDLE}x{HANDLE}+{x}+{y}")
        self.canvas = tk.Canvas(self.root, bg=KEY, highlightthickness=0, width=HANDLE, height=HANDLE)
        self.canvas.pack(fill="both", expand=True)
        self.class_icons = {k: tk.PhotoImage(master=self.root, data=v) for k, v in CLASS_ICONS.items()}
        self.canvas.bind("<ButtonPress-1>", self._press)
        self.canvas.bind("<B1-Motion>", self._drag)
        self.canvas.bind("<ButtonRelease-1>", self._release)
        self.canvas.bind("<Button-3>", self._menu)
        self.canvas.bind("<Double-Button-1>", lambda e: self.open_settings())
        self.root.after(100, self.tick)
        if cfg["auto_update"] and self.updater.enabled:
            self.root.after(4000, self.check_updates)

    # --- Fenster ---
    def _press(self, e):
        self._dx, self._dy = e.x, e.y
        self._moved = False

    def _drag(self, e):
        self._moved = True
        self.root.geometry(f"+{e.x_root - self._dx}+{e.y_root - self._dy}")

    def _release(self, e):
        if self._moved:
            self._save()
        elif self.gear_box and self.gear_box[0] <= e.x <= self.gear_box[2] \
                and self.gear_box[1] <= e.y <= self.gear_box[3]:
            self.open_settings()

    def _save(self):
        self.cfg["x"], self.cfg["y"] = self.root.winfo_x(), self.root.winfo_y()
        self.cfg.pop("dot_skills", None)
        try:
            os.makedirs(CONFIG_DIR, exist_ok=True)
            with open(CONFIG_PATH, "w", encoding="utf-8") as f:
                json.dump(self.cfg, f, indent=2, ensure_ascii=False)
        except OSError:
            pass

    def set_option(self, key, value):
        self.cfg[key] = value
        if key == "alpha":
            self.root.attributes("-alpha", value)
        self._save()

    def _menu(self, e):
        m = tk.Menu(self.root, tearoff=0, bg="#22222b", fg=FG, activebackground="#34344a",
                    activeforeground=FG, bd=0, font=(FONT, 9))
        row = self._row_at(e.y)
        if row is not None and not row[4]:
            eid, name = row[2], row[3]
            m.add_command(label=f"„{name}“ umbenennen …", command=lambda: self._rename(eid, name))
            m.add_separator()
        m.add_command(label="Einstellungen …", command=self.open_settings)
        m.add_command(label="Vorschau zeigen (5 s)", command=self.preview)
        if self.cap is not None and self.diag_dir:
            if self.cap.diag is None:
                m.add_command(label="Diagnose-Aufnahme starten", command=self._diag_start)
            else:
                m.add_command(label="Notiz zur Diagnose …", command=self._diag_note)
                m.add_command(label="Diagnose-Aufnahme beenden", command=self._diag_stop)
        m.add_separator()
        if self.update_info:
            m.add_command(label=f"Update auf {self.update_info['version']} installieren …",
                          command=self.offer_update)
        elif self.updater.enabled:
            m.add_command(label="Nach Updates suchen", command=lambda: self.check_updates(manual=True))
        m.add_command(label="Beenden", command=self.quit)
        m.tk_popup(e.x_root, e.y_root)

    def preview(self):
        self.preview_until = time.time() + 5

    def open_settings(self):
        if self.settings is not None and self.settings.win.winfo_exists():
            self.settings.win.deiconify(); self.settings.win.lift(); self.settings.win.focus_force()
            return
        self.settings = SettingsWindow(self)

    def _diag_start(self):
        try:
            self.cap.diag = DiagRecorder(self.diag_dir)
            self.cap.diag.write({"t": time.time(), "event": "start", "version": APP_VERSION,
                                 "servers": self.cap.conns.describe() if self.cap.conns else None})
        except Exception as e:
            messagebox.showerror(APP_NAME, f"Diagnose-Aufnahme konnte nicht starten:\n{e}",
                                 parent=self.root)

    def _diag_note(self):
        self.root.attributes("-topmost", False)
        t = time.time()
        text = simpledialog.askstring(
            "Notiz", "Was stimmt gerade nicht? (z. B. „Anna 100 % → 40 %, Overlay zeigt 100 %“)",
            parent=self.root)
        self.root.attributes("-topmost", True)
        if text and self.cap.diag:
            self.cap.diag.write({"t": t, "note": text})
            self.cap.diag.notes += 1

    def _diag_stop(self):
        d = self.cap.diag
        self.cap.diag = None
        if d:
            d.close()
            self.root.attributes("-topmost", False)
            messagebox.showinfo(APP_NAME, f"Diagnose gespeichert in:\n{d.dir}", parent=self.root)
            self.root.attributes("-topmost", True)

    def _row_at(self, y):
        for r in self.rows:
            if r[0] <= y < r[1]:
                return r
        return None

    def _rename(self, eid, old):
        self.root.attributes("-topmost", False)
        new = simpledialog.askstring("Umbenennen", "Name:", initialvalue=old, parent=self.root)
        self.root.attributes("-topmost", True)
        if new:
            self.state.custom_names[eid] = new.strip()

    def quit(self):
        if self.cap is not None and self.cap.diag is not None:
            self._diag_stop()
        self._save()
        self.root.destroy()
        if self.relaunch_exe:
            Updater.relaunch(self.relaunch_exe)

    # --- Updates ---
    def check_updates(self, manual=False, done=None):
        """Im Hintergrund prüfen; done(text) meldet das Ergebnis (für die Einstellungen)."""
        def work():
            try:
                info, err = self.updater.check(), None
            except Exception as e:
                info, err = None, str(e)
            self.root.after(0, lambda: self._checked(info, err, manual, done))
        threading.Thread(target=work, daemon=True).start()

    def _checked(self, info, err, manual, done):
        if info:
            self.update_info = info
            self.update_offered = False
            text = f"Version {info['version']} ist verfügbar."
        elif err:
            text = "Prüfung fehlgeschlagen (keine Verbindung?)"
        else:
            text = f"Du hast die neueste Version ({APP_VERSION})."
        if done:
            done(text)      # Einstellungsfenster bietet das Update selbst an
            return
        if info and manual:
            self.offer_update()
        elif manual and not done:
            messagebox.showinfo(APP_NAME, text, parent=self.root)

    def _in_game(self):
        return self.fg_watch is not None and self.fg_watch.state() == "game"

    def offer_update(self):
        info = self.update_info
        if not info or self.updating:
            return
        self.update_offered = True
        notes = info["notes"]
        if len(notes) > 600:
            notes = notes[:600] + " …"
        if not self.updater.can_install:
            if messagebox.askyesno(APP_NAME, f"Version {info['version']} ist verfügbar.\n\n"
                                   "Download-Seite öffnen?", parent=self.root):
                webbrowser.open(info["page"])
            return
        msg = f"Version {info['version']} ist verfügbar (du hast {APP_VERSION})."
        if notes:
            msg += f"\n\nNeu:\n{notes}"
        msg += "\n\nJetzt installieren? Die App startet danach neu."
        if messagebox.askyesno(f"Update – {APP_NAME}", msg, parent=self.root):
            self._install_update(info)

    def _install_update(self, info):
        self.updating = True
        win = tk.Toplevel(self.root)
        win.overrideredirect(True)
        win.attributes("-topmost", True)
        win.configure(bg=PANEL)
        W, H = 280, 64
        sx, sy = win.winfo_screenwidth(), win.winfo_screenheight()
        win.geometry(f"{W}x{H}+{(sx - W) // 2}+{(sy - H) // 3}")
        c = tk.Canvas(win, width=W, height=H, bg=PANEL, highlightthickness=0)
        c.pack()
        c.create_text(16, 20, text=f"Update auf {info['version']} wird geladen …", fill=FG,
                      anchor="w", font=(FONT, 10, "bold"))
        rrect(c, 16, 38, W - 16, 46, 4, fill=CARD)
        bar = rrect(c, 16, 38, 24, 46, 4, fill=ACCENT)
        state = {"p": 0.0, "res": None}

        def work():
            try:
                state["res"] = ("ok", self.updater.install(info, lambda p: state.__setitem__("p", p)))
            except Exception as e:
                state["res"] = ("err", e)

        def poll():
            p = max(0.03, min(1.0, state["p"]))
            c.delete(bar_id[0])
            bar_id[0] = rrect(c, 16, 38, 16 + (W - 32) * p, 46, 4, fill=ACCENT)
            if state["res"] is None:
                win.after(100, poll)
                return
            win.destroy()
            kind, val = state["res"]
            if kind == "ok":
                self.relaunch_exe = val
                self.quit()
            else:
                self.updating = False
                if isinstance(val, PermissionError):
                    why = "Keine Schreibrechte im Ordner der App."
                else:
                    why = str(val)
                if messagebox.askyesno(APP_NAME, f"Update fehlgeschlagen:\n{why}\n\n"
                                       "Download-Seite im Browser öffnen?", parent=self.root):
                    webbrowser.open(info["page"])

        bar_id = [bar]
        threading.Thread(target=work, daemon=True).start()
        win.after(100, poll)

    # --- Logik ---
    def _visible(self, members, now):
        """Welche Zeilen werden angezeigt? Aktualisiert den Alarmzustand."""
        thr = self.cfg["threshold"]
        warn = self.cfg["mode"] == "warn" and now >= self.preview_until
        out = []
        for m in members:
            if m["self"] and not self.cfg["show_self"]:
                continue
            mx, hp, eid = m["max"], m["hp"], m["eid"]
            if not mx or hp is None:
                continue          # HP noch unbekannt -> nichts anzeigen (schon gar nicht "TOT")
            frac = max(0.0, min(1.0, hp / mx))
            dead = hp <= 0
            debuffed = self.cfg["warn_debuff"] and bool(m["debuffs"])
            if dead or frac < thr or debuffed:
                self.alarm_until[eid] = now + self.cfg["linger"]
            self._animate(eid, frac, now)
            if not warn or self.alarm_until.get(eid, 0) > now:
                out.append((m, frac, dead))
        return out

    def _animate(self, eid, frac, now):
        d = self.disp.get(eid, frac)
        d += (frac - d) * 0.35
        if abs(frac - d) < 0.002:
            d = frac
        self.disp[eid] = d
        g = self.ghost.get(eid)
        if g is None or frac >= g[0]:
            self.ghost[eid] = [frac, now]
        elif g[0] > frac and now - g[1] > 0.45:
            g[0] = max(frac, g[0] - 0.025)
        if g is not None and frac < g[0] and g[1] < now - 2:
            pass

    def _update_visibility(self, now):
        """Overlay nur zeigen, wenn Aion 2 (oder die App selbst) im Vordergrund ist."""
        if now - self.last_fg_check < 0.25:
            return
        self.last_fg_check = now
        show = True
        if self.fg_watch is not None and self.cfg.get("only_in_game", True):
            show = self.fg_watch.state() in ("game", "self") or now < self.preview_until
        if show and self.hidden:
            self.root.deiconify()
            self.root.attributes("-topmost", True)
            self.hidden = False
        elif not show and not self.hidden:
            self.root.withdraw()
            self.hidden = True

    # --- Zeichnen ---
    def tick(self):
        if self.update_info and not self.update_offered and not self.updating \
                and time.time() > getattr(self, "_next_offer_check", 0):
            self._next_offer_check = time.time() + 2
            if not self._in_game():
                self.root.after(0, self.offer_update)
        now = time.time()
        self._update_visibility(now)
        self.state.prune(now)
        members, nmsg, last = self.state.snapshot()
        d = self.cap.diag if self.cap is not None else None
        if d is not None and now - self.last_diag_log >= 1.0:
            self.last_diag_log = now
            d.write({"t": now, "shown": [[hex(m["eid"]), m["name"], m["hp"], m["max"], len(m["debuffs"])]
                                         for m in members],
                     "msgs": nmsg, "resyncs": self.cap.resyncs, "err": self.cap.error})
        live = nmsg > 0 and now - last < 5
        rows = self._visible(members, now)
        c = self.canvas
        c.delete("all")
        self.rows = []
        self.gear_box = None
        always = self.cfg["mode"] == "always" or now < self.preview_until

        if not rows and not always:
            w = h = HANDLE
            self._draw_handle(c, live, nmsg, d is not None)
        else:
            w = WIDTH
            h = PAD + HEADER_H + max(1, len(rows)) * (ROW_H + ROW_GAP) - ROW_GAP + PAD
            if not rows:
                h = PAD + HEADER_H + 34 + PAD
            rrect(c, 0, 0, w - 1, h - 1, 12, fill=PANEL, outline=PANEL_EDGE, width=1)
            below = sum(1 for _, f, dd in rows if dd or f < self.cfg["threshold"])
            ndeb = sum(1 for m, _, dd in rows if m["debuffs"] and not dd) if self.cfg["warn_debuff"] else 0
            self._draw_header(c, w, live, nmsg, d is not None, always, below, ndeb)
            y = PAD + HEADER_H
            if not rows:
                c.create_text(w / 2, y + 14, text="Warte auf Gruppendaten …",
                              fill=DIM, font=(FONT, 9))
            for m, frac, dead in rows:
                self._draw_row(c, m, frac, dead, y, now)
                self.rows.append((y, y + ROW_H, m["eid"], m["name"], m["self"]))
                y += ROW_H + ROW_GAP
        if (w, h) != self.size:
            self.size = (w, h)
            self.root.geometry(f"{w}x{h}")
            c.config(width=w, height=h)
        self.root.after(50, self.tick)

    def _draw_handle(self, c, live, nmsg, rec):
        s = HANDLE
        col = GREEN if live else (FAINT if nmsg == 0 else RED)
        c.create_oval(1, 1, s - 2, s - 2, fill=PANEL, outline=PANEL_EDGE, width=1)
        k = s / 2 - 0.5
        rrect(c, k - 2.5, 9, k + 2.5, s - 10, 2, fill=col)
        rrect(c, 9, k - 2.5, s - 10, k + 2.5, 2, fill=col)
        if rec:
            c.create_oval(s - 11, 4, s - 5, 10, fill=RED, outline="")

    def _draw_header(self, c, w, live, nmsg, rec, always, n, ndeb=0):
        y = PAD + HEADER_H / 2 - 3
        col = GREEN if live else (FAINT if nmsg == 0 else RED)
        # kleines Kreuz-Logo
        x = PAD + 9
        rrect(c, x - 2, y - 7, x + 2, y + 7, 1.5, fill=col)
        rrect(c, x - 7, y - 2, x + 7, y + 2, 1.5, fill=col)
        title = "Gruppe" if always else "HP-Warnung"
        c.create_text(PAD + 24, y, text=title, fill=FG, anchor="w", font=(FONT, 10, "bold"))
        if rec:   # nur noch der Hinweis auf eine laufende Diagnose-Aufnahme
            c.create_text(PAD + 24 + (62 if always else 92), y + 1, text="● REC", fill=RED,
                          anchor="w", font=(FONT, 8, "bold"))
        # Zahnrad nur in der Daueranzeige, nicht bei einer HP-Warnung
        # (Einstellungen bleiben per Rechtsklick / Doppelklick erreichbar)
        if always:
            gx, gy = w - PAD - 10, y
            self.gear_box = (gx - 11, gy - 11, gx + 11, gy + 11)
            c.create_text(gx, gy, text="\u2699", fill=DIM, font=(FONT, 12))

    def _draw_row(self, c, m, frac, dead, y, now):
        x0, x1 = PAD, WIDTH - PAD
        flash = now - m["last_drop"] < 0.9
        if dead:
            bg = CARD_FLASH if int(now * 3) % 2 == 0 else CARD_HURT
        elif flash:
            bg = CARD_FLASH
        elif frac < CRITICAL:
            bg = CARD_HURT
        else:
            bg = CARD_SELF if m["self"] else CARD
        if m["self"]:
            # eigener Charakter: blauer Rahmen + Farbstreifen links
            rrect(c, x0, y, x1, y + ROW_H, 9, fill=bg, outline=ACCENT, width=2)
            rrect(c, x0 + 3, y + 8, x0 + 7, y + ROW_H - 8, 2, fill=ACCENT)
        else:
            rrect(c, x0, y, x1, y + ROW_H, 9, fill=bg)
        ix0, ix1 = x0 + (14 if m["self"] else 10), x1 - 10
        # Zeile 1: Name und Prozent
        name_fg = ACCENT if m["self"] else FG
        nx = ix0
        icon = self.class_icons.get(m["cls"])
        if icon is not None:
            c.create_image(ix0, y + 13, image=icon, anchor="w")
            nx += 24
        c.create_text(nx, y + 13, text=m["name"], fill=name_fg, anchor="w",
                      font=(FONT, 10, "bold"))
        if dead:
            rrect(c, ix1 - 38, y + 5, ix1, y + 21, 7, fill=RED)
            c.create_text(ix1 - 19, y + 13, text="TOT", fill="white", font=(FONT, 8, "bold"))
        else:
            c.create_text(ix1, y + 13, text=f"{frac * 100:.0f} %", fill=hp_color(frac), anchor="e",
                          font=(FONT, 11, "bold"))
        # Balken mit Schadens-Nachlauf
        by0, by1 = y + 25, y + 33
        bw = ix1 - ix0
        rrect(c, ix0, by0, ix1, by1, 4, fill=BAR_BG)
        g = self.ghost.get(m["eid"], [frac])[0]
        d = self.disp.get(m["eid"], frac)
        if g > d and not dead:
            rrect(c, ix0, by0, ix0 + max(8, bw * g), by1, 4, fill=GHOST)
        if d > 0.001 and not dead:
            rrect(c, ix0, by0, ix0 + max(8, bw * d), by1, 4, fill=hp_color(frac))
        # Zeile 3: Zahlen und Schaden
        tid = c.create_text(ix0, y + 42, text=f"{fmt(m['hp'])} / {fmt(m['max'])}", fill=DIM, anchor="w",
                            font=(FONT, 8))
        debs = [d for d in m["debuffs"] if d[0] > now] if self.cfg["warn_debuff"] and not dead else []
        if debs:
            known = [d[0] for d in debs if d[1]]
            t = "DoT" if len(debs) == 1 else f"{len(debs)} DoTs"
            if known:
                t += f" · {max(1, int(max(known) - now + 0.99))} s"
            dx = c.bbox(tid)[2] + 8
            tw = c.create_text(0, -100, text=t, font=(FONT, 8, "bold"))
            bw_ = c.bbox(tw)[2] - c.bbox(tw)[0]; c.delete(tw)
            rrect(c, dx, y + 35, dx + bw_ + 16, y + 49, 7, fill=PURPLE_BG)
            c.create_oval(dx + 5, y + 39.5, dx + 10, y + 44.5, fill=PURPLE, outline="")
            c.create_text(dx + 13, y + 42, text=t, fill=PURPLE, anchor="w", font=(FONT, 8, "bold"))
        if flash and not dead and m["drop"]:
            t = f"−{fmt(m['drop'])}"
            tw = 7 * len(t) + 8
            rrect(c, ix1 - tw, y + 35, ix1, y + 49, 7, fill="#5a1d22")
            c.create_text(ix1 - tw / 2, y + 42, text=t, fill="#ff8f93", font=(FONT, 8, "bold"))

    def run(self):
        self.root.mainloop()


class Slider(tk.Canvas):
    """Flacher Schieberegler: abgerundete Spur, gefüllter Anteil, runder Knopf."""

    def __init__(self, parent, lo, hi, val, cb, width=340):
        super().__init__(parent, width=width, height=22, bg=PANEL, highlightthickness=0, cursor="hand2")
        self.lo, self.hi, self.val, self.cb = lo, hi, val, cb
        self.bind("<Button-1>", self._click)
        self.bind("<B1-Motion>", self._click)
        self.bind("<Configure>", lambda e: self._draw())

    def _x(self, v):
        w = self.winfo_width() if self.winfo_width() > 1 else int(self["width"])
        return 9 + (w - 18) * (v - self.lo) / (self.hi - self.lo)

    def _click(self, e):
        w = self.winfo_width()
        frac = min(1, max(0, (e.x - 9) / max(1, w - 18)))
        v = int(round(self.lo + frac * (self.hi - self.lo)))
        if v != self.val:
            self.val = v
            self.cb(v)
        self._draw()

    def _draw(self):
        self.delete("all")
        w = self.winfo_width() if self.winfo_width() > 1 else int(self["width"])
        x = self._x(self.val)
        rrect(self, 9, 8, w - 9, 14, 3, fill=CARD)
        rrect(self, 9, 8, max(15, x), 14, 3, fill=ACCENT)
        self.create_oval(x - 8, 3, x + 8, 19, fill="#f2f4f8", outline=ACCENT, width=2)


class Toggle(tk.Frame):
    """Text links, Schalter rechts."""

    def __init__(self, parent, text, var, cb):
        super().__init__(parent, bg=PANEL, cursor="hand2")
        self.var, self.cb = var, cb
        self.lbl = tk.Label(self, text=text, bg=PANEL, fg=FG, font=(FONT, 10))
        self.lbl.pack(side="left")
        self.sw = tk.Canvas(self, width=38, height=22, bg=PANEL, highlightthickness=0)
        self.sw.pack(side="right")
        for wdg in (self, self.lbl, self.sw):
            wdg.bind("<Button-1>", self._toggle)
        self._draw()

    def _toggle(self, e=None):
        self.var.set(not self.var.get())
        self._draw()
        self.cb()

    def _draw(self):
        c = self.sw; c.delete("all")
        on = bool(self.var.get())
        rrect(c, 1, 2, 37, 20, 9, fill=ACCENT if on else CARD, outline="" if on else PANEL_EDGE)
        x = 28 if on else 10
        c.create_oval(x - 7, 4, x + 7, 18, fill="white" if on else DIM, outline="")


class SettingsWindow:
    """Dunkles Einstellungsfenster mit richtiger Titelleiste."""

    def __init__(self, ov):
        self.ov = ov
        cfg = ov.cfg
        w = self.win = tk.Toplevel(ov.root)
        w.title(f"Einstellungen – {APP_NAME}")
        w.configure(bg=PANEL)
        w.resizable(False, False)
        w.attributes("-topmost", True)
        if os.path.exists(ov.ico):
            try:
                w.iconbitmap(ov.ico)
            except tk.TclError:
                pass
        self._dark_titlebar()

        outer = tk.Frame(w, bg=PANEL, padx=22, pady=18)
        outer.pack(fill="both", expand=True)

        # Kopf
        head = tk.Frame(outer, bg=PANEL)
        head.pack(fill="x")
        logo = tk.Canvas(head, width=34, height=34, bg=PANEL, highlightthickness=0)
        logo.pack(side="left")
        rrect(logo, 1, 1, 33, 33, 9, fill=CARD)
        rrect(logo, 14.5, 7, 19.5, 27, 2, fill=GREEN)
        rrect(logo, 7, 14.5, 27, 19.5, 2, fill=GREEN)
        tt = tk.Frame(head, bg=PANEL)
        tt.pack(side="left", padx=12)
        tk.Label(tt, text=APP_NAME, bg=PANEL, fg=FG, font=(FONT, 13, "bold")).pack(anchor="w")
        self.ver_lbl = tk.Label(tt, text=f"Version {APP_VERSION}", bg=PANEL, fg=DIM, font=(FONT, 9))
        self.ver_lbl.pack(anchor="w")
        if ov.updater.enabled:
            self._button(head, "Updates suchen", self._check_updates).pack(side="right")

        # Anzeige-Modus (Segment-Schalter)
        self._section(outer, "Anzeige")
        seg = tk.Frame(outer, bg=CARD, padx=3, pady=3)
        seg.pack(fill="x")
        self.mode_btns = {}
        for val, label in (("warn", "Nur bei Warnung"), ("always", "Immer anzeigen")):
            b = tk.Label(seg, text=label, font=(FONT, 9, "bold"), padx=10, pady=7, cursor="hand2")
            b.pack(side="left", fill="x", expand=True)
            b.bind("<Button-1>", lambda e, v=val: self._set_mode(v))
            self.mode_btns[val] = b
        self._paint_mode()

        # Warnschwelle
        self.thr_val = self._section(outer, "Warnen, wenn HP unter", value=True)
        Slider(outer, 50, 99, int(round(cfg["threshold"] * 100)), self._thr_changed).pack(fill="x")
        self._thr_changed(int(round(cfg["threshold"] * 100)), save=False)

        # Optionen
        self._section(outer, "Optionen")
        self.v_self = tk.BooleanVar(value=cfg["show_self"])
        self._check(outer, "Eigene HP anzeigen", self.v_self,
                    lambda: ov.set_option("show_self", self.v_self.get()))
        self.v_game = tk.BooleanVar(value=cfg["only_in_game"])
        self._check(outer, "Nur anzeigen, wenn Aion 2 im Vordergrund ist", self.v_game,
                    lambda: ov.set_option("only_in_game", self.v_game.get()))

        self.v_deb = tk.BooleanVar(value=cfg["warn_debuff"])
        self._check(outer, "Schaden über Zeit (Blutung, Gift …) anzeigen", self.v_deb,
                    lambda: ov.set_option("warn_debuff", self.v_deb.get()))
        self.v_upd = tk.BooleanVar(value=cfg["auto_update"])
        self._check(outer, "Beim Start nach Updates suchen", self.v_upd,
                    lambda: ov.set_option("auto_update", self.v_upd.get()))

        self.alpha_val = self._section(outer, "Deckkraft", value=True)
        Slider(outer, 40, 100, int(round(cfg["alpha"] * 100)), self._alpha_changed).pack(fill="x")
        self._alpha_changed(int(round(cfg["alpha"] * 100)), save=False)

        # Aktionen
        acts = tk.Frame(outer, bg=PANEL)
        acts.pack(fill="x", pady=(16, 0))
        self._button(acts, "Vorschau zeigen", ov.preview, primary=True).pack(side="left")
        self._button(acts, "Gruppe zurücksetzen", ov.state.reset).pack(side="left", padx=8)

        tk.Frame(outer, bg=PANEL_EDGE, height=1).pack(fill="x", pady=(16, 10))
        foot = tk.Frame(outer, bg=PANEL)
        foot.pack(fill="x")
        tk.Label(foot, text="Overlay: ziehen = verschieben · Rechtsklick = Menü · Doppelklick = Einstellungen",
                 bg=PANEL, fg=FAINT, font=(FONT, 8)).pack(side="left")
        self._button(outer, "Schließen", w.destroy).pack(anchor="e", pady=(10, 0))

        w.update_idletasks()
        sw, sh = w.winfo_screenwidth(), w.winfo_screenheight()
        ww, wh = w.winfo_width(), w.winfo_height()
        w.geometry(f"+{(sw - ww) // 2}+{(sh - wh) // 3}")
        w.focus_force()

    def _dark_titlebar(self):
        try:
            self.win.update_idletasks()
            hwnd = ctypes.windll.user32.GetParent(self.win.winfo_id())
            val = ctypes.c_int(1)
            for attr in (20, 19):   # DWMWA_USE_IMMERSIVE_DARK_MODE
                ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(val), ctypes.sizeof(val))
        except Exception:
            pass

    def _section(self, parent, text, value=False):
        row = tk.Frame(parent, bg=PANEL)
        row.pack(fill="x", pady=(16, 6))
        tk.Label(row, text=text.upper(), bg=PANEL, fg=DIM, font=(FONT, 8, "bold")).pack(side="left")
        if value:
            lbl = tk.Label(row, bg=PANEL, fg=FG, font=(FONT, 9, "bold"))
            lbl.pack(side="right")
            return lbl

    def _check(self, parent, text, var, cb):
        Toggle(parent, text, var, cb).pack(fill="x", pady=3)

    def _button(self, parent, text, cmd, primary=False):
        bg, hv = (ACCENT, "#8bbcff") if primary else (CARD, "#2a2a36")
        fg = "#0d1a2c" if primary else FG
        b = tk.Label(parent, text=text, bg=bg, fg=fg, font=(FONT, 9, "bold"), padx=14, pady=7,
                     cursor="hand2")
        b.bind("<Button-1>", lambda e: cmd())
        b.bind("<Enter>", lambda e: b.config(bg=hv))
        b.bind("<Leave>", lambda e: b.config(bg=bg))
        return b

    def _check_updates(self):
        self.ver_lbl.config(text=f"Version {APP_VERSION} · suche …")

        def done(text):
            if self.win.winfo_exists():
                self.ver_lbl.config(text=f"Version {APP_VERSION} · {text}")
            if self.ov.update_info:
                self.ov.offer_update()
        self.ov.check_updates(manual=True, done=done)

    def _set_mode(self, v):
        self.ov.set_option("mode", v)
        self._paint_mode()

    def _paint_mode(self):
        for val, b in self.mode_btns.items():
            on = self.ov.cfg["mode"] == val
            b.config(bg=ACCENT if on else CARD, fg="#0d1a2c" if on else DIM)

    def _thr_changed(self, v, save=True):
        self.thr_val.config(text=f"{v} %")
        self.ov.cfg["threshold"] = v / 100
        if save:
            self._save_later()

    def _alpha_changed(self, v, save=True):
        self.alpha_val.config(text=f"{v} %")
        self.ov.cfg["alpha"] = v / 100
        self.ov.root.attributes("-alpha", v / 100)
        if save:
            self._save_later()

    def _save_later(self):
        if getattr(self, "_pending", None):
            self.win.after_cancel(self._pending)
        self._pending = self.win.after(400, self.ov._save)


# --------------------------------------------------------------------------- #

def main():
    ap = argparse.ArgumentParser(description="HealthMeter – Gruppen-HP-Overlay für Aion 2")
    ap.add_argument("--process", default="aion2", help="Teil des Prozessnamens (Standard: aion2)")
    ap.add_argument("--iface", default=None, help="Netzwerkschnittstelle (Standard: automatisch)")
    ap.add_argument("--replay", default=None, help="Aufnahme (.pcap) abspielen statt live")
    ap.add_argument("--server", default=None, help="Nur bei --replay: Server ip:port (Standard: automatisch)")
    ap.add_argument("--speed", type=float, default=1.0, help="Nur bei --replay: Abspielgeschwindigkeit")
    ap.add_argument("--diagnose", action="store_true", help="Diagnose-Aufnahme sofort starten")
    ap.add_argument("--pos", default=None, help="Fensterposition x,y (überschreibt Einstellung)")
    args = ap.parse_args()
    Updater.cleanup_old()

    cfg = {}
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, encoding="utf-8") as f:
                cfg = json.load(f)
        except (OSError, ValueError):
            cfg = {}

    if args.pos:
        cfg["x"], cfg["y"] = (int(v) for v in args.pos.split(","))

    state = PartyState()
    stop_evt = threading.Event()

    if args.replay:
        server = None
        if args.server:
            ip, port = args.server.rsplit(":", 1); server = (ip, int(port))
        else:
            # Server = Quelle mit den meisten Nutzdaten auf einem Nicht-HTTPS-Port
            sizes = {}
            for i, pkt in enumerate(PcapReader(args.replay)):
                if IP in pkt and TCP in pkt and pkt[TCP].sport not in (80, 443):
                    k = (pkt[IP].src, pkt[TCP].sport)
                    sizes[k] = sizes.get(k, 0) + len(pkt[TCP].payload)
                if i > 3000: break
            server = max(sizes, key=sizes.get)
        cap = Capture(state)
        threading.Thread(target=replay, args=(args.replay, cap, server, args.speed, stop_evt),
                         daemon=True).start()
        status = lambda: f"Wiedergabe {os.path.basename(args.replay)}  x{args.speed:g}"
    else:
        if not os.path.exists(NPCAP_DLL):
            r = tk.Tk(); r.withdraw()
            if messagebox.askyesno(
                    APP_NAME,
                    "Npcap ist nicht installiert.\n\n"
                    "Npcap wird benötigt, um den Spielverkehr mitzulesen.\n"
                    "Download-Seite (npcap.com) jetzt öffnen?", parent=r):
                webbrowser.open("https://npcap.com/#download")
            r.destroy()
            sys.exit(1)

        conns = GameConnections(args.process)
        conns.start()
        cap = Capture(state, conns)
        iface = args.iface or cfg.get("iface") or conf.iface
        try:
            sniffer = AsyncSniffer(iface=iface, filter="tcp and not port 443 and not port 80",
                                   prn=cap.on_packet, store=False)
            sniffer.start()
            time.sleep(0.5)
            if not sniffer.running:
                raise RuntimeError("Mitlesen wurde sofort beendet")
        except Exception as e:
            r = tk.Tk(); r.withdraw()
            if not is_admin() and messagebox.askyesno(
                    APP_NAME,
                    f"Mitlesen konnte nicht starten:\n{e}\n\n"
                    "Vermutlich sind Administratorrechte nötig. Als Administrator neu starten?",
                    parent=r):
                restart_as_admin()
            elif is_admin():
                messagebox.showerror(APP_NAME, f"Mitlesen konnte nicht starten:\n{e}", parent=r)
            r.destroy()
            sys.exit(1)

        def status():
            if cap.error:
                return "Fehler: " + cap.error[:40]
            if not conns.process:
                return "Spiel nicht gefunden"
            if not conns.endpoints:
                return f"{conns.process}: keine Verbindung"
            return f"{conns.process} – live"

    base = os.path.dirname(sys.executable if getattr(sys, "frozen", False) else os.path.abspath(__file__))
    fg_watch = None if args.replay else ForegroundWatch(args.process)
    ov = Overlay(state, status, cfg, cap, base, fg_watch)
    if args.diagnose:
        ov._diag_start()
    ov.run()
    stop_evt.set()


if __name__ == "__main__":
    main()
