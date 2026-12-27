# OpenSiteGuard 1.2.0

Per usare i sorgenti estrai lo ZIP in una cartella nuova. Apri il terminale nella cartella che contiene questo progetto. Su Windows puoi sostituire `python` con `py`.

```sh
python -m opensiteguard --version
python -m unittest discover
python -m opensiteguard ./examples --format structured --redact-paths
```

Per installare il programma con il file WHL, apri il terminale nella cartella del pacchetto ed esegui il comando seguente. Funziona anche senza collegamento a Internet se Python e pip sono già installati.

```sh
python -m pip install --no-index --no-deps opensiteguard-1.2.0-py3-none-any.whl
```

Con il pacchetto installato puoi aprire l'interfaccia con `opensiteguard-desktop`. Per controllare una cartella di file destinati alla pubblicazione, sostituisci `./dist` con il suo percorso. Scegli nomi nuovi per i rapporti e salvali fuori dalla cartella da analizzare.

```sh
opensiteguard ./dist --redact-paths --format structured --html analisi.html --json analisi.json
```

Il codice di uscita 1 indica che ci sono segnalazioni da esaminare. Il 2 indica che la verifica o la scrittura è rimasta incompleta. Con il codice 0 controlla anche la voce `outcome`. Se compare `NOT APPLICABLE`, il programma potrebbe aver ricevuto una cartella vuota.

## Prova di riservatezza

Dalla cartella dei sorgenti esegui `python -m examples.private_marker`. Il programma crea un file temporaneo con un marcatore inventato. Il risultato atteso è `FAIL` con codice 1, regola `demo.private-marker` e posizione `file-2`. Il marcatore viene escluso dal rapporto. Il controllo si attiva solo nell'esempio.

Per provare il sistema di valutazione esegui `python -m benchmark.adapter | python benchmark/score.py`. I 12 casi sono sintetici. Il risultato riguarda esclusivamente questi esempi.

## Cosa copre la versione

La 1.2.0 separa il motore dalle interfacce e permette di aggiungere verifiche tramite codice Python fidato. Non riconosce automaticamente una formula proprietaria, non applica ancora contratti completi e non ricostruisce la storia delle segnalazioni. Per ora evita di inserire formule, segreti o dati di clienti nei file di configurazione. Il file di esempio accetta soltanto limiti e preferenze di riservatezza.
