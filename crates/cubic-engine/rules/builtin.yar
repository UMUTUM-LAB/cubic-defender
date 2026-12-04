// Règles intégrées à CUBIC DEFENDER.
// La chaîne EICAR est écrite en hexadécimal pour que ce fichier source
// ne soit lui-même jamais détecté par un antivirus.

rule EICAR_Test_File
{
    meta:
        description = "Fichier de test antivirus standard EICAR (inoffensif)"
        severity = "test"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"

    strings:
        $eicar = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A }

    condition:
        // Le fichier EICAR officiel commence par la chaîne et fait au plus 128 octets.
        $eicar at 0 and filesize <= 128
}
