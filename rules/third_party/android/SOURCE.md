Règles YARA pour applications Android malveillantes, reprises du paquet « full » de
[YARA Forge](https://yarahq.github.io) du 20/12/2026. Seule modification : chaque condition
est limitée aux fichiers Android (DEX, APK, bibliothèque ELF, certificat).

| Auteur | Licence | Familles |
| --- | --- | --- |
| Deutsche Telekom Security | MIT | TeaBot |
| Volexity | BSD 2 clauses | BadBazaar, BadSignal, BadSolar |
| WithSecure | BSD 2 clauses | FallSpy |
| Sekoia.io | Detection Rule License 1.1 | Cerberus, Xenomorph, Bahamut, FastFire, StrongPity, SpyNote, GuardZoo, XploitSPY, Guerrilla |

Textes complets dans `LICENSES`. Règles écartées et raisons : `tools/mobile/build_android_rules.py`.
