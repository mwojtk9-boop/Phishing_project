rule Phish_HTML_Smuggling_Or_Obfuscation
{
    meta:
        description = "Wykrywa techniki HTML smugglingu lub wielowarstwowo obfuskowany JavaScript (atob/eval) w zalacznikach HTML/HTM"
        severity = "high"
        mitre_attack = "T1027.006"
    strings:
        $s_atob = "atob" ascii nocase
        $s_uint8 = "Uint8Array" ascii
        $s_blob = "new Blob(" ascii
        $s_objurl = "createObjectURL" ascii
        $s_mssave = "msSaveOrOpenBlob" ascii
        $s_unescape = "unescape(" ascii nocase
        $s_fromchar = "String.fromCharCode" ascii
        $s_eval = "eval(" ascii
    condition:
        filesize < 10MB and (
            (2 of ($s_atob, $s_uint8, $s_blob, $s_objurl, $s_mssave)) or
            ($s_atob and $s_eval) or
            (#s_atob > 10) or
            ($s_unescape and $s_eval) or
            ($s_fromchar and $s_eval)
        )
}

rule Phish_ISO_Container_Delivery
{
    meta:
        description = "Wykrywa obraz plyty ISO 9660 z plikami wykonywalnymi lub skrotami (omijanie Mark-of-the-Web)"
        severity = "high"
        mitre_attack = "T1553.005"
    strings:
        $iso_sig = "CD001"
        $ext_lnk = ".lnk" ascii wide nocase
        $ext_exe = ".exe" ascii wide nocase
        $ext_vbs = ".vbs" ascii wide nocase
        $ext_js  = ".js"  ascii wide nocase
        $ext_bat = ".bat" ascii wide nocase
        $ext_cmd = ".cmd" ascii wide nocase
    condition:
        $iso_sig at 0x8001 and (1 of ($ext_*))
}

rule Phish_Office_OOXML_Suspicious_Content
{
    meta:
        description = "Wykrywa makra VBA, zdalne szablony lub osadzone obiekty OLE w dokumentach OOXML (.docx/.xlsx)"
        severity = "high"
        mitre_attack = "T1221"
    strings:
        $zip_magic = { 50 4B 03 04 }
        $vba = "vbaProject.bin" ascii
        $ext_rel = "TargetMode=\"External\"" ascii
        $ole = "oleObject" ascii
        $active_x = "activeX" ascii
    condition:
        $zip_magic at 0 and (1 of ($vba, $ext_rel, $ole, $active_x))
}

rule Phish_PDF_Active_Actions
{
    meta:
        description = "Wykrywa aktywne akcje w PDF (JavaScript, Launch, OpenAction/AA z linkiem)"
        severity = "high"
        mitre_attack = "T1566.001"
    strings:
        $pdf_magic = "%PDF"
        $js1 = "/JavaScript" ascii
        $js2 = "/JS" ascii
        $open = "/OpenAction" ascii
        $aa = "/AA" ascii
        $launch = "/Launch" ascii
        $uri = "/URI" ascii
    condition:
        $pdf_magic at 0 and (
            (1 of ($js1, $js2, $launch)) or
            (($open or $aa) and $uri)
        )
}

rule Phish_PDF_External_Link_Annotation
{
    meta:
        description = "Wykrywa dokument PDF z klikalnymi adnotacjami prowadzacymi do zewnetrznych URL (czesty wektor phishingu)"
        severity = "low"
        mitre_attack = "T1566.001"
    strings:
        $pdf_magic = "%PDF"
        $annot = "/Annot" ascii
        $uri = "/URI" ascii
        $http = "http" ascii nocase
    condition:
        $pdf_magic at 0 and $annot and $uri and $http
}

rule Phish_Calendar_Invite_Phishing_Lure
{
    meta:
        description = "Wykrywa zaproszenia kalendarzowe (.ics) z zewnetrznym linkiem lub osadzonym HTML imitujacym paragon/wysylke"
        severity = "medium"
        mitre_attack = "T1566.001"
    strings:
        $ics_begin = "BEGIN:VCALENDAR" ascii nocase
        $vevent = "BEGIN:VEVENT" ascii nocase
        $http = "http://" ascii nocase
        $https = "https://" ascii nocase
        $html_p = "<p>" ascii nocase
        $html_br = "<br" ascii nocase
        $lure1 = "receipt" ascii nocase
        $lure2 = "invoice" ascii nocase
        $lure3 = "membership" ascii nocase
        $lure4 = "shipment" ascii nocase
        $lure5 = "payment" ascii nocase
    condition:
        $ics_begin and $vevent and (
            ($http or $https) or
            ($html_p and $html_br and 1 of ($lure*))
        )
}
