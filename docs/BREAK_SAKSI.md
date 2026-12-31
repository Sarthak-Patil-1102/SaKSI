# Break SaKSI
Change a record without being caught. Everything is synthetic.

**From the browser:** open `/console.html` → Break SaKSI. "Run a secret attack" picks one nobody is told about: look at
the alerts, name the attack, then press "Reveal it".

**Directly in the database:** the departments' databases are plain SQLite files, as an insider would see them.
```bash
sqlite3 saksi-data/REV-PUNE.db "UPDATE records SET fields=replace(fields,'Patil','Thief') WHERE record_id='712-PUNE-001'"
```
The alert appears within about 2 seconds. Deleting rows and inserting new ones works too.

**Rules:** you win if a changed, deleted or backdated record raises no alert and its paper still shows green.
Not counted, because we already say we cannot stop them (see THREAT_MODEL.md): a false first entry, everyone
in both states colluding, and editing the running program itself.
