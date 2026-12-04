# CUBIC DEFENDER

Antivirus open source pour Windows, écrit en Rust. Licence Apache 2.0.

> **État : MVP en cours.** Pour l'instant c'est un scanner en ligne de commande
> basé sur [YARA-X](https://virustotal.github.io/yara-x/). Il ne protège pas encore
> en temps réel. L'exécutable n'est pas signé : testez-le dans une machine virtuelle.

## Utilisation

```
cubic-defender scan C:\Users\moi\Downloads          analyse un dossier
cubic-defender scan --quarantine C:\chemin          analyse + mise en quarantaine
cubic-defender scan --rules C:\mes-regles C:\chemin  ajoute vos règles .yar
cubic-defender scan --json C:\chemin                 sortie JSON
cubic-defender quarantine list                       liste la quarantaine
cubic-defender quarantine restore <id>               restaure un fichier
cubic-defender quarantine delete <id>                supprime définitivement
```

Codes de sortie : `0` rien trouvé, `1` menace détectée, `2` erreur.

La quarantaine est dans `%ProgramData%\CubicDefender\Quarantine`
(il faut lancer la console en administrateur, ou passer `--quarantine-dir`).

## Tester avec EICAR

Le fichier [EICAR](https://www.eicar.org/download-anti-malware-testfile/) est un faux
virus inoffensif, reconnu par tous les antivirus. Dans une VM, téléchargez `eicar.com`
(Windows Defender peut le supprimer : désactivez la protection en temps réel de la VM
ou ajoutez une exclusion), puis :

```
cubic-defender scan -v C:\dossier-de-test
```

## Organisation du code

| Dossier | Rôle |
|---|---|
| `crates/cubic-engine` | Moteur : compilation des règles YARA-X, analyse, quarantaine |
| `crates/cubic-engine/rules` | Règles intégrées à l'exécutable |
| `crates/cubic-cli` | Exécutable `cubic-defender.exe` |
| `.github/workflows` | Compilation et tests automatiques sous Windows |

## Compiler

```
cargo test
cargo build --release
```

L'exécutable se trouve dans `target/release/cubic-defender.exe`.
