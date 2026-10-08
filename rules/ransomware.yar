/* ------------------------------------------------------------------ *
 * rules/ransomware.yar
 * Bundled ruleset for ransomware_case_analysis
 *
 * family rules   -> meta.family, mapped to a family attribution score
 * *_behavior     -> ransomware behaviour markers (notes, destruction,
 *                   encryption, extortion) that hold even when the
 *                   family is unknown/custom
 * ------------------------------------------------------------------ */

rule ransom_lockbit
{
    meta:
        author = "ransomware_case_analysis"
        family = "LockBit"
        category = "family"
        description = "LockBit builder / note markers"
    strings:
        $a = "lockbit" nocase ascii wide
        $b = "Restore-My-Files.txt" nocase ascii wide
        $c = "LockBitSupp" ascii wide
        $d = "lockbit_2.0" ascii wide
    condition:
        any of them
}

rule ransom_blackcat
{
    meta:
        author = "ransomware_case_analysis"
        family = "BlackCat/ALPHV"
        category = "family"
        description = "ALPHV / BlackCat ransomware markers"
    strings:
        $a = "alphv" nocase ascii wide
        $b = "BlackCat ransomware" nocase ascii wide
        $c = "blackcat2" nocase ascii wide
        $d = "ALPHV_MODULAR" ascii
    condition:
        any of them
}

rule ransom_conti
{
    meta:
        author = "ransomware_case_analysis"
        family = "Conti"
        category = "family"
        description = "Conti ransomware markers"
    strings:
        $a = "Conti ransomware" nocase ascii wide
        $b = "conti_help" nocase ascii wide
        $c = "ContiTeam" nocase ascii wide
        $d = "contip" nocase ascii wide
        $e = "CONTI" wide
    condition:
        any of ($a, $b, $c, $d) or $e
}

rule ransom_revil
{
    meta:
        author = "ransomware_case_analysis"
        family = "REvil/Sodinokibi"
        category = "family"
        description = "REvil / Sodinokibi markers"
    strings:
        $a = "sodinokibi" nocase ascii wide
        $b = "REvil" ascii wide
        $c = /RECOVER-[0-9A-Fa-f]{6,}-FILES/i
        $d = "revil_" ascii
        $e = "Sodin" ascii wide
    condition:
        any of them
}

rule ransom_ryuk
{
    meta:
        author = "ransomware_case_analysis"
        family = "Ryuk"
        category = "family"
        description = "Ryuk ransomware markers"
    strings:
        $a = "RyukReadme" nocase ascii wide
        $b = "encrypted by Ryuk" nocase ascii wide
        $c = "Ryuk's" ascii wide
        $d = "WIZARD SPIDER" nocase ascii wide
    condition:
        any of them
}

rule ransom_maze
{
    meta:
        author = "ransomware_case_analysis"
        family = "Maze/Egregor"
        category = "family"
        description = "Maze / Egregor ransomware markers"
    strings:
        $a = "Egregor" nocase ascii wide
        $b = "Maze ransomware" nocase ascii wide
        $c = "maze_readme" nocase ascii wide
        $d = "egregor_" ascii
    condition:
        any of them
}

rule ransom_clop
{
    meta:
        author = "ransomware_case_analysis"
        family = "Clop"
        category = "family"
        description = "Clop ransomware markers"
    strings:
        $a = "CL0P" ascii wide
        $b = "Clop ransomware" nocase ascii wide
        $c = /!+restore-files!+/i
        $d = "clop_64" nocase ascii wide
    condition:
        any of them
}

rule ransom_blackbasta
{
    meta:
        author = "ransomware_case_analysis"
        family = "BlackBasta"
        category = "family"
        description = "BlackBasta ransomware markers"
    strings:
        $a = "BlackBasta" nocase ascii wide
        $b = "blackbasta_" ascii
        $c = "Basta ransomware" nocase ascii wide
    condition:
        any of them
}

rule ransom_akira
{
    meta:
        author = "ransomware_case_analysis"
        family = "Akira"
        category = "family"
        description = "Akira ransomware markers"
    strings:
        $a = "Akira ransomware" nocase ascii wide
        $b = "akira_readme" nocase ascii wide
        $c = "akira_decrypt" nocase ascii wide
        $d = ".akira" ascii wide
    condition:
        any of them
}

rule ransom_play
{
    meta:
        author = "ransomware_case_analysis"
        family = "Play"
        category = "family"
        description = "Play ransomware markers"
    strings:
        $a = "Play ransomware" nocase ascii wide
        $b = "How To Restore Files.txt" nocase ascii wide
        $c = "playlock" nocase ascii wide
    condition:
        any of them
}

rule ransom_babuk
{
    meta:
        author = "ransomware_case_analysis"
        family = "Babuk"
        category = "family"
        description = "Babuk / Babyuk ransomware markers"
    strings:
        $a = "Babuk" nocase ascii wide
        $b = "Babyuk" nocase ascii wide
        $c = "babyuk_encrypt" nocase ascii wide
        $d = ".babyuk" ascii wide
    condition:
        any of them
}

rule ransom_hive
{
    meta:
        author = "ransomware_case_analysis"
        family = "Hive"
        category = "family"
        description = "Hive ransomware markers"
    strings:
        $a = "Hive ransomware" nocase ascii wide
        $b = "HiveLeak" nocase ascii wide
        $c = "hive_decryptor" nocase ascii wide
    condition:
        any of them
}

rule ransom_ransomhub
{
    meta:
        author = "ransomware_case_analysis"
        family = "RansomHub"
        category = "family"
        description = "RansomHub ransomware markers"
    strings:
        $a = "RansomHub" nocase ascii wide
        $b = "ransomhub_" ascii
    condition:
        any of them
}

rule ransom_medusa
{
    meta:
        author = "ransomware_case_analysis"
        family = "Medusa"
        category = "family"
        description = "Medusa ransomware markers"
    strings:
        $a = "Medusa ransomware" nocase ascii wide
        $b = "MedusaWorm" nocase ascii wide
        $c = "medusa_readme" nocase ascii wide
        $d = "medusalocker" nocase ascii wide
    condition:
        any of them
}

rule ransom_medusalocker
{
    meta:
        author = "ransomware_case_analysis"
        family = "MedusaLocker"
        category = "family"
        description = "MedusaLocker ransomware markers"
    strings:
        $a = "MedusaLocker" nocase ascii wide
        $b = "medusa locker" nocase ascii wide
        $c = "medusaleak" nocase ascii wide
    condition:
        any of them
}

rule ransom_hunters
{
    meta:
        author = "ransomware_case_analysis"
        family = "Hunters International"
        category = "family"
        description = "Hunters International ransomware markers"
    strings:
        $a = "Hunters International" nocase ascii wide
        $b = "hunters_international" nocase ascii wide
    condition:
        any of them
}

rule ransom_phobos
{
    meta:
        author = "ransomware_case_analysis"
        family = "Phobos"
        category = "family"
        description = "Phobos ransomware markers"
    strings:
        $a = "Phobos ransomware" nocase ascii wide
        $b = "phobos_decrypt" nocase ascii wide
        $c = ".phobos" ascii wide
        $d = "Phobos locker" nocase ascii wide
    condition:
        any of them
}

rule ransom_makop
{
    meta:
        author = "ransomware_case_analysis"
        family = "Makop"
        category = "family"
        description = "Makop ransomware markers"
    strings:
        $a = "Makop ransomware" nocase ascii wide
        $b = "makop_" ascii
        $c = "READ-FOR-DECRYPT" nocase ascii wide
    condition:
        any of them
}

rule ransom_mallox
{
    meta:
        author = "ransomware_case_analysis"
        family = "Mallox"
        category = "family"
        description = "Mallox ransomware markers"
    strings:
        $a = "Mallox" nocase ascii wide
        $b = "mallox ransomware" nocase ascii wide
        $c = ".mallox" ascii wide
    condition:
        any of them
}

rule ransom_djvu
{
    meta:
        author = "ransomware_case_analysis"
        family = "STOP/Djvu"
        category = "family"
        description = "STOP / Djvu ransomware markers"
    strings:
        $a = "Djvu" ascii wide
        $b = "ShadowExplorer" nocase ascii wide
        $c = "Your personal ID" nocase ascii wide
        $d = "STOP ransomware" nocase ascii wide
        $e = ".djvu" ascii wide
        $f = "stop_file" nocase ascii
    condition:
        2 of them
}

rule ransom_rhysida
{
    meta:
        author = "ransomware_case_analysis"
        family = "Rhysida"
        category = "family"
        description = "Rhysida ransomware markers"
    strings:
        $a = "Rhysida" nocase ascii wide
        $b = "critical_breach" nocase ascii wide
    condition:
        any of them
}

rule ransom_blacksuit
{
    meta:
        author = "ransomware_case_analysis"
        family = "BlackSuit"
        category = "family"
        description = "BlackSuit ransomware markers"
    strings:
        $a = "BlackSuit" nocase ascii wide
        $b = "black suit ransomware" nocase ascii wide
    condition:
        any of them
}

rule ransom_royal
{
    meta:
        author = "ransomware_case_analysis"
        family = "Royal"
        category = "family"
        description = "Royal ransomware markers"
    strings:
        $a = "Royal ransomware" nocase ascii wide
        $b = "royal_black" nocase ascii wide
        $c = "ROYAL_" ascii wide
    condition:
        any of them
}

rule ransom_qilin
{
    meta:
        author = "ransomware_case_analysis"
        family = "Qilin/Agenda"
        category = "family"
        description = "Qilin / Agenda ransomware markers"
    strings:
        $a = "Qilin ransomware" nocase ascii wide
        $b = "Agenda ransomware" nocase ascii wide
        $c = ".qilin" ascii wide
        $d = "qilin_" ascii
    condition:
        any of them
}

rule ransom_wannacry
{
    meta:
        author = "ransomware_case_analysis"
        family = "WannaCry"
        category = "family"
        description = "WannaCry worm markers"
    strings:
        $a = "WannaCrypt" nocase ascii wide
        $b = "WannaCry" nocase ascii wide
        $c = "WNCRY" ascii wide
        $d = "MS17-010" nocase ascii wide
        $e = "wcry" nocase ascii wide
        $f = "tasksche.exe" nocase ascii wide
    condition:
        any of them
}

rule ransom_petya
{
    meta:
        author = "ransomware_case_analysis"
        family = "Petya/NotPetya"
        category = "family"
        description = "Petya / NotPetya destructive malware markers"
    strings:
        $a = "NotPetya" nocase ascii wide
        $b = "perfc.dat" ascii nocase
        $c = "Petya" wide
        $e = "1MvTixfN2x4mH45An42LeRo7UXFMWri" ascii
    condition:
        any of ($a, $b, $c, $e)
}

rule ransom_vicesociety
{
    meta:
        author = "ransomware_case_analysis"
        family = "Vice Society"
        category = "family"
        description = "Vice Society ransomware markers"
    strings:
        $a = "Vice Society" nocase ascii wide
        $b = "vicesociety" nocase ascii wide
    condition:
        any of them
}

rule ransom_ragnar
{
    meta:
        author = "ransomware_case_analysis"
        family = "Ragnar Locker"
        category = "family"
        description = "Ragnar Locker ransomware markers"
    strings:
        $a = "RagnarLocker" nocase ascii wide
        $b = "Ragnar Locker" nocase ascii wide
        $c = "ragnar_locker" nocase ascii wide
    condition:
        any of them
}

rule ransom_mountlocker
{
    meta:
        author = "ransomware_case_analysis"
        family = "Mount Locker"
        category = "family"
        description = "Mount Locker / Astro Locker ransomware markers"
    strings:
        $a = "MountLocker" nocase ascii wide
        $b = "Astro Locker" nocase ascii wide
        $c = "mount_locker" nocase ascii wide
    condition:
        any of them
}

rule ransom_nefilim
{
    meta:
        author = "ransomware_case_analysis"
        family = "Nefilim"
        category = "family"
        description = "Nefilim ransomware markers"
    strings:
        $a = "Nefilim" nocase ascii wide
        $b = "nefilim_" ascii
    condition:
        any of them
}

rule ransom_hellokitty
{
    meta:
        author = "ransomware_case_analysis"
        family = "HelloKitty"
        category = "family"
        description = "HelloKitty ransomware markers"
    strings:
        $a = "HelloKitty" nocase ascii wide
        $b = "hello kitty ransomware" nocase ascii wide
        $c = "kitty_stealer" nocase ascii wide
    condition:
        any of them
}

rule ransom_suncrypt
{
    meta:
        author = "ransomware_case_analysis"
        family = "SunCrypt"
        category = "family"
        description = "SunCrypt ransomware markers"
    strings:
        $a = "SunCrypt" nocase ascii wide
        $b = "suncrypt_" ascii
    condition:
        any of them
}

rule ransom_avaddon
{
    meta:
        author = "ransomware_case_analysis"
        family = "Avaddon"
        category = "family"
        description = "Avaddon ransomware markers"
    strings:
        $a = "Avaddon" nocase ascii wide
        $b = "avaddon_" ascii
    condition:
        any of them
}

rule ransom_whispergate
{
    meta:
        author = "ransomware_case_analysis"
        family = "WhisperGate"
        category = "family"
        description = "WhisperGate destructive wiper (fake ransomware)"
    strings:
        $a = "WhisperGate" nocase ascii wide
        $b = "Your hard drive has been corrupted" nocase ascii wide
        $c = "www.tiramisu" nocase ascii wide
    condition:
        any of them
}

rule ransom_hermeticwiper
{
    meta:
        author = "ransomware_case_analysis"
        family = "HermeticWiper"
        category = "family"
        description = "HermeticWiper destructive wiper"
    strings:
        $a = "HermeticWiper" nocase ascii wide
        $b = "hermetic_wiper" nocase ascii wide
        $c = "c:\\windows\\system32\\drivers\\partmgr.sys" nocase ascii
    condition:
        2 of them
}

rule ransom_caddywiper
{
    meta:
        author = "ransomware_case_analysis"
        family = "CaddyWiper"
        category = "family"
        description = "CaddyWiper destructive wiper"
    strings:
        $a = "CaddyWiper" nocase ascii wide
        $b = "caddy_wiper" nocase ascii wide
    condition:
        any of them
}

/* ------------------------------------------------------------------ *
 * Behaviour rules - fire even when the family is unknown/custom
 * ------------------------------------------------------------------ */

rule ransom_note_template_behavior
{
    meta:
        author = "ransomware_case_analysis"
        category = "behavior"
        description = "Embedded ransom-note template"
    strings:
        $a = "your files have been encrypted" nocase ascii wide
        $b = "all your files have been encrypted" nocase ascii wide
        $c = "have been encrypted" nocase ascii wide
        $d = "decrypt your files" nocase ascii wide
        $e = "files are encrypted" nocase ascii wide
        $f = "your network has been breached" nocase ascii wide
        $g = "double extortion" nocase ascii wide
        $h = "do not rename" nocase ascii wide
    condition:
        $a or $b or 3 of them
}

rule ransom_note_filename_behavior
{
    meta:
        author = "ransomware_case_analysis"
        category = "behavior"
        description = "Common ransom-note filenames"
    strings:
        $a = "README_FOR_DECRYPT" nocase ascii wide
        $b = "!please_read_me!" nocase ascii wide
        $c = "!!!RESTORE-FILES!!!" nocase ascii wide
        $d = "RESTORE-MY-FILES.TXT" nocase ascii wide
        $e = "HOW_TO_BACK_FILES" nocase ascii wide
        $f = "HOW_TO_RECOVER" nocase ascii wide
        $g = "FILES_ENCRYPTED" nocase ascii wide
        $h = "READ_ME.txt" nocase ascii wide
    condition:
        any of them
}

rule ransom_shadow_deletion_behavior
{
    meta:
        author = "ransomware_case_analysis"
        category = "behavior"
        description = "Shadow copy / recovery inhibition commands (T1490)"
    strings:
        $a = "vssadmin delete shadows" nocase ascii wide
        $b = "wmic shadowcopy delete" nocase ascii wide
        $c = "wbadmin delete catalog" nocase ascii wide
        $d = "recoveryenabled No" nocase ascii wide
        $e = "Delete Shadows /All" nocase ascii wide
        $f = "manage-bde -protectors -disable" nocase ascii wide
        $g = "bcdedit /set {default} bootstatuspolicy ignoreallfailures" nocase ascii wide
        $h = "resstore" nocase ascii
    condition:
        any of them
}

rule ransom_defender_disable_behavior
{
    meta:
        author = "ransomware_case_analysis"
        category = "behavior"
        description = "Security-product disable commands (T1562.001)"
    strings:
        $a = "Set-MpPreference -DisableRealtimeMonitoring" nocase ascii wide
        $b = "Add-MpPreference -ExclusionPath" nocase ascii wide
        $c = "sc stop WinDefend" nocase ascii wide
        $d = "net stop WinDefend" nocase ascii wide
        $e = "taskkill /IM MsMpEng" nocase ascii wide
        $f = "netsh advfirewall set allprofiles off" nocase ascii wide
        $g = "Set-MpPreference -DisableIOAVProtection" nocase ascii wide
    condition:
        any of them
}

rule ransom_mass_encryption_behavior
{
    meta:
        author = "ransomware_case_analysis"
        category = "behavior"
        description = "CryptoAPI/file-enumeration combination typical of encryptors"
    strings:
        $c1 = "CryptEncrypt" ascii wide
        $c2 = "BCryptEncrypt" ascii wide
        $c3 = "CryptImportPublicKeyInfo" ascii wide
        $f1 = "FindFirstFile" ascii wide
        $f2 = "FindNextFile" ascii wide
        $f3 = "FindFirstFileNameW" ascii wide
        $k1 = "CryptAcquireContext" ascii wide
        $k2 = "CryptGenKey" ascii wide
        $k3 = "CryptImportKey" ascii wide
        $k4 = "CryptStringToBinary" ascii wide
    condition:
        (any of ($c*) and (2 of ($f*) or 2 of ($k*)))
}

rule ransom_extortion_payment_behavior
{
    meta:
        author = "ransomware_case_analysis"
        category = "behavior"
        description = "Payment / negotiation wording typical of ransom notes"
    strings:
        $a = "bitcoin" nocase ascii wide
        $b = ".onion" nocase ascii wide
        $c = "tor browser" nocase ascii wide
        $d = "decryption costs" nocase ascii wide
        $e = "wallet" nocase ascii wide
        $f = "payment" nocase ascii wide
        $g = "negotiate" nocase ascii wide
        $h = "no money" nocase ascii wide
    condition:
        4 of them
}

rule ransom_credential_dump_behavior
{
    meta:
        author = "ransomware_case_analysis"
        category = "behavior"
        description = "Credential access tooling used for lateral movement (T1003)"
    strings:
        $a = "sekurlsa::logonpasswords" nocase ascii wide
        $b = "mimikatz" nocase ascii wide
        $c = "comsvcs.dll MiniDump" nocase ascii wide
        $d = "lsass" nocase ascii wide
        $e = "procdump" nocase ascii wide
        $f = "ntds.dit" nocase ascii wide
    condition:
        2 of them
}
