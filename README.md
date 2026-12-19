# HealthMeter

Kleines Overlay für Heiler in Aion 2 (früher „Aion 2 Gruppen-HP“): Es warnt, sobald ein Gruppenmitglied HP verliert
oder Schaden über Zeit (Blutung, Gift …) von einem Gegner hat, damit du schnell heilen bzw.
reinigen kannst. DoTs erscheinen lila mit Restzeit. Deine eigene Zeile ist blau hervorgehoben.

Das Overlay erscheint nur, wenn Aion 2 im Vordergrund ist.

## Download

**[Neueste Version herunterladen](https://github.com/dennishardt/aion-overlay/releases/latest)**
→ dort `HealthMeter.exe` laden und in einen eigenen Ordner legen (z. B. `Dokumente\HealthMeter`).

## Einrichten (einmalig)

1. **Npcap installieren:** <https://npcap.com/#download> – die Standardeinstellungen passen.
   Fehlt Npcap, weist die App beim Start darauf hin.
2. **`HealthMeter.exe` starten.** Windows warnt beim ersten Start evtl. mit
   „Der Computer wurde durch Windows geschützt“, weil die Datei nicht signiert ist:
   **Weitere Informationen → Trotzdem ausführen**.
3. Spiel starten und einer Gruppe beitreten.

## Bedienung

- **Ziehen** = Overlay verschieben
- **Rechtsklick** = Menü (Einstellungen, Vorschau, Namen ändern, Beenden)
- **Doppelklick** oder **Zahnrad** = Einstellungen (Anzeigemodus, Warnschwelle, Deckkraft …)

## Updates

Die App sucht beim Start nach neuen Versionen. Gibt es eine, fragt sie nach – aber nie mitten
im Spiel, sondern erst, wenn Aion 2 nicht im Vordergrund ist. Ein Klick auf **Ja** lädt das
Update und startet die App neu. Manuell: Rechtsklick → *Nach Updates suchen*.

Die .exe sollte deshalb in einem Ordner liegen, in dem du schreiben darfst (nicht unter „Programme“).

## Wie funktioniert das?

Die App liest mit Npcap passiv den Datenverkehr vom Spielserver mit (nur lesen, nichts wird
verändert oder gesendet) und wertet die HP-Daten der Gruppe aus. Sie greift nicht in das Spiel ein.

**Hinweis:** Tools, die den Netzwerkverkehr eines Spiels mitlesen, sind laut den
Nutzungsbedingungen vieler Spiele nicht erlaubt. Nutzung auf eigenes Risiko.

## Für Entwickler

Neue Version veröffentlichen: `APP_VERSION` in `aion2_overlay.py` erhöhen, committen, dann

```powershell
.\release.ps1 "Was ist neu"
```

Das Skript setzt den Tag `vX.Y` und pusht ihn; GitHub Actions baut die .exe und erstellt das Release.
