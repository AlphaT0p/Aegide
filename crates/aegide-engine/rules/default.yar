// Aegide built-in YARA-X rules.
//
// Conservative on purpose: the generic rules only look at scripts (never PE files), so
// Windows binaries, games and other security tools that merely contain these strings
// are left alone. A match quarantines the file; a restored file is trusted by hash.
//
// Patterns are written so that this file, and Aegide's own sources, never match them.

/// Scripts and text files: not a PE image, at most 2 MB.
private rule Aegide_Script
{
    condition:
        filesize < 2MB and uint16(0) != 0x5A4D
}

/// Harmless test file: a file starting with the 21 ASCII bytes "AEGIDE-YARA-TEST-FILE".
/// Hex-encoded so the rule text (embedded in Aegide) does not contain the marker itself.
rule Aegide_Yara_Test
{
    meta:
        description = "Harmless Aegide YARA-X test file"
    strings:
        $marker = { 41 45 47 49 44 45 2D 59 41 52 41 2D 54 45 53 54 2D 46 49 4C 45 }
    condition:
        $marker at 0
}

/// PowerShell started with a long Base64 command (-e, -ec, -enc ... -EncodedCommand).
rule Aegide_PowerShell_EncodedCommand
{
    meta:
        description = "Script launching PowerShell with a long encoded command"
    strings:
        $re = /(powershell|pwsh)(\.exe)?["']?\s.{0,200}[-\/]e(c|n[a-z]{0,12})?\s+["']?[A-Za-z0-9+\/=]{60,}/ nocase
    condition:
        Aegide_Script and $re
}

/// Packed PowerShell loader: decodes a blob, then executes it.
rule Aegide_PowerShell_Obfuscated
{
    meta:
        description = "Heavily obfuscated PowerShell (decode then Invoke-Expression)"
    strings:
        $exec = /(\biex|invoke-expression)[\s(]/ nocase
        $b64 = /frombase64string\s*\(/ nocase
        $gzip = /(gzip|deflate)stream/ nocase
        $xor = /\s-bxor\s/ nocase
        $char = /\[char\]\s*\d{2,3}/ nocase
    condition:
        Aegide_Script and $exec and $b64 and ($gzip or $xor or #char > 20)
}

/// Deletes shadow copies or backups, or disables recovery: ransomware preparation.
rule Aegide_Recovery_Sabotage
{
    meta:
        description = "Script deleting shadow copies, backups or disabling Windows recovery"
    strings:
        $vss = /vssadmin(\.exe)?["']?\s+delete\s+shadows/ nocase
        $wmic = /wmic(\.exe)?["']?\s+shadowcopy\s+delete/ nocase
        $wbadmin = /wbadmin(\.exe)?["']?\s+delete\s+(catalog|systemstatebackup)/ nocase
        $bcd = /bcdedit(\.exe)?["']?\s+\/set\s+\{?[a-z]+\}?\s+recoveryenabled\s+no/ nocase
    condition:
        Aegide_Script and any of them
}

/// Turns Microsoft Defender protections off.
rule Aegide_Defender_Tampering
{
    meta:
        description = "Script disabling Microsoft Defender protections"
    strings:
        $mp = /set-mppreference\s.{0,80}-disable(realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning)\s+(\$true|1)/ nocase
        $reg = /disableantispyware["']?\s.{0,40}(\/d\s+1|-value\s+1)/ nocase
        $sc = /sc(\.exe)?\s+(stop|config)\s+windefend/ nocase
    condition:
        Aegide_Script and any of them
}
