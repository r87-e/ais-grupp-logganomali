# Logg-anomali med LLM

## Vad gör det här?

Det här projektet tränar en maskininlärningsmodell som läser säkerhetslogs och flaggar ovanliga händelser. En TF-IDF-vektoriserare omvandlar varje loggrad till siffror, och en IsolationForest hittar linjer som avviker från normalmönstret, till exempel SSH-bruteforce, sudo-eskalering eller skannertrafik. Om Ollama är installerat kan modellen också generera en naturlig incident-sammanfattning på engelska. Utan Ollama fungerar allt annat precis som vanligt.

## Snabbstart

```bash
python3 -m venv venv && source venv/bin/activate && pip install -r requirements.txt
python train.py
python attack.py
```

Första kommandot skapar en virtuell Python-miljö och installerar beroenden. `train.py` genererar syntetisk loggdata automatiskt om `logs.csv` saknas, tränar modellen och skriver ut precision/recall. `attack.py` visar hur en angripare kan formulera om en skadlig loggrad så att modellen missar den.

## Valfritt: LLM-sammanfattning med Ollama

`summarize.py` skickar flaggade loggrader till en lokal LLM och ber om en incidentsammanfattning. Ollama krävs inte; om det inte är installerat skriver scriptet ut ett tydligt meddelande och använder en regelbaserad sammanfattning istället.

```bash
# Installera Ollama från https://ollama.com
ollama pull llama3
ollama serve        # i ett separat terminalfönster
python summarize.py
```

## Vad ni ska leverera

### För G

- [ ] Projektet körs utan fel från ren venv (de tre kommandon i Snabbstart)
- [ ] `train.py` skriver ut precision och recall för anomali-klassen
- [ ] Kort dokumentation: vad modellen gör, vilka parametrar ni valt, och varför
- [ ] Ni har kört `attack.py` och kan förklara vad mimikry-attacken gör
- [ ] Live-demo för klassen (5-7 minuter)

### För VG

- [ ] Jämför minst två metoder (till exempel IsolationForest mot LocalOutlierFactor eller One-Class SVM) och motivera vilket alternativ som presterar bäst
- [ ] Robusthetstest: systematisk utvärdering av hur modellen klarar adversariella omskrivningar (bygg på `attack.py`)
- [ ] Integration mot SIEM eller SOAR: skicka flaggade larm till Wazuh, ett webhook eller liknande
- [ ] Ren och reproducerbar kod: README som någon annan kan följa, kommentarer, inga hårdkodade hemliga variabler

## Roller i teamet

| Roll | Ansvar |
|------|--------|
| **Data** | Utöka `generate_data.py` med fler attackmönster eller riktig loggdata |
| **Modell** | Tunar parametrar, provar alternativa algoritmer, jämför metrics |
| **Attack/säkerhet** | Utökar `attack.py`, dokumenterar säkerhetssvagheter i `SECURITY.md` |
| **Presentation** | Demo, slides, skriver README och sammanfattar resultat |

## Attackera er egen modell

Starta med att köra:

```bash
python attack.py
```

Scriptet visar en konkret mimikry-attack: en skadlig SSH-loggrad skrivs om med ofarliga nyckelord och undviker detektering. Er uppgift (särskilt för VG) är att:

1. Förstå varför omskrivningen fungerar (TF-IDF är nyckelordsbaserad).
2. Prova ytterligare omskrivningar på andra attacktyper (sudo-eskalering, skannare).
3. Diskutera i `SECURITY.md` hur modellen skulle kunna göras mer robust.

## Skala upp med riktig data

Vill ni testa på riktiga loggar kan ni ladda ner öppen data:

- **Loghub**: https://github.com/logpai/loghub (samling av systemloggar från Linux, HDFS, Apache med mera)
- **HDFS log dataset**: https://zenodo.org/record/3227177

Byt ut `logs.csv` mot er egna CSV (med kolumnerna `line` och valfritt `label`) och kör om `train.py`.

## Länkback till portalen

Mer information om uppgiftskrav, deadlines och inlämning finns på **Grupprojekt-sidan i kursportalen**: https://web-gilt-three-68.vercel.app/
