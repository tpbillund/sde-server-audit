<#
.SYNOPSIS
    Miljørapport-script til elev-servere (AD, DHCP, DNS, GPO, Shares m.m.)
.DESCRIPTION
    Virker i Windows PowerShell 5.1 (standard på Server 2016 / 2019 / 2022 / 2025) og i PowerShell 7.

    Anbefalet kørsel (virker også på Server 2016, som ellers ikke bruger TLS 1.2):
        [Net.ServicePointManager]::SecurityProtocol = 'Tls12'
        iwr -useb https://raw.githubusercontent.com/tpbillund/sde-server-audit/main/Get-MiljoRapport.ps1 -OutFile $env:TEMP\r.ps1
        powershell -ExecutionPolicy Bypass -File $env:TEMP\r.ps1

    Eller lokalt: .\Get-MiljoRapport.ps1   (kør PowerShell som administrator)
#>

# ===============================================================================
# INDSTILLINGER
# ===============================================================================

$LogonDage = 30        # Hvor mange dage tilbage der kigges i DC'ens Security-log

# ===============================================================================
# ADMIN-TJEK (virker også når scriptet køres via iex, hvor #Requires ikke er pålidelig)
# ===============================================================================

$erAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $erAdmin) {
    Write-Host ""
    Write-Host "  Scriptet skal køres i en PowerShell startet som Administrator." -ForegroundColor Red
    Write-Host ""
    return
}

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch { }

# DomainRole: 0/1 = workstation, 2/3 = server, 4/5 = domænecontroller
$script:ErDC        = ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4)
$script:DomaeneFQDN = $null
$script:UNCKilder   = [System.Collections.Generic.List[object]]::new()
$script:ADComputere = @{}
$script:LogonData   = @{}

# ===============================================================================
# OUTPUT-SYSTEM - skærm MED farver, fil med REN tekst
# ===============================================================================

$script:RapportBuffer = [System.Collections.Generic.List[string]]::new()

function Out-Linje {
    param(
        [string]$Tekst,
        [string]$Farve = "White",
        [switch]$IngenBuffer
    )
    Write-Host $Tekst -ForegroundColor $Farve
    if (-not $IngenBuffer) { $script:RapportBuffer.Add($Tekst) }
}

function Write-Header {
    param([string]$Titel)
    $linje = "#" * 62
    Out-Linje "" -IngenBuffer
    $script:RapportBuffer.Add("")
    Out-Linje $linje      "Cyan"
    Out-Linje "#  $Titel" "White"
    Out-Linje $linje      "Cyan"
}

function Write-SubHeader {
    param([string]$Titel)
    Out-Linje "" -IngenBuffer
    $script:RapportBuffer.Add("")
    Out-Linje "  -- $Titel --" "Yellow"
}

function Write-Ok        { param([string]$Besked) Out-Linje "  [OK]  $Besked" "Green" }
function Write-Advarsel  { param([string]$Besked) Out-Linje "  [!]   $Besked" "Red" }
function Write-Springer  { param([string]$Besked) Out-Linje "  [-]   $Besked" "DarkGray" }
function Write-Info      { param([string]$Besked) Out-Linje "        $Besked" "Gray" }
function Write-Seperator { Out-Linje "  $("-" * 56)" "DarkGray" }

function Write-Item {
    param([string]$Label, [string]$Vaerdi)
    Out-Linje "        $($Label.PadRight(25)) : $Vaerdi" "White"
}

# Tekst med farve på skærm men markering i filen
function Write-Status {
    param([string]$Tekst, [string]$Farve, [string]$Marker)
    Write-Host "        $Tekst" -ForegroundColor $Farve
    $script:RapportBuffer.Add("        $Marker $Tekst")
}

# Null-sikker PadRight (undgår fejl når en værdi er $null)
function Pad { param($Vaerdi, [int]$Bredde) return ("$Vaerdi").PadRight($Bredde) }

function Test-Modul {
    param([string]$Navn)
    if (-not (Get-Module -ListAvailable -Name $Navn)) {
        Write-Springer "Modul '$Navn' ikke tilgængeligt - springer over."
        return $false
    }
    Import-Module $Navn -ErrorAction SilentlyContinue
    return $true
}

# ===============================================================================
# HJÆLPEFUNKTIONER TIL NETVÆRK / SERVERTYPE
# ===============================================================================

function Test-Port {
    param([string]$Maal, [int]$Port, [int]$Timeout = 700)
    $klient = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $klient.BeginConnect($Maal, $Port, $null, $null)
        if ($ar.AsyncWaitHandle.WaitOne($Timeout)) {
            $klient.EndConnect($ar)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        $klient.Close()
    }
}

function Get-Vurdering {
    param([string]$AdOs, $Ttl, [int[]]$Porte)

    if ($AdOs -like "*Windows*") { return "Windows" }
    if ($AdOs -match "Samba")    { return "Linux/Unix - Samba (meldt ind i domænet)" }
    if ($AdOs)                   { return "Linux/Unix - $AdOs (meldt ind i domænet)" }

    $har135  = $Porte -contains 135
    $har445  = $Porte -contains 445
    $har3389 = $Porte -contains 3389

    if ($har135 -or $har3389) {
        if ($Ttl -and $Ttl -le 64) { return "Uklart (Windows-porte, men Linux-TTL)" }
        return "Sandsynligvis Windows"
    }
    if ($har445) { return "Sandsynligvis Linux/Unix med Samba" }
    if ($Ttl) {
        if ($Ttl -le 64)  { return "Sandsynligvis Linux/Unix" }
        if ($Ttl -le 128) { return "Sandsynligvis Windows" }
        return "Netværksudstyr?"
    }
    return "Ukendt"
}

function Get-VaertInfo {
    # Returnerer IP, hostnavn, OS fra AD, TTL, åbne porte og en vurdering af typen
    param([string]$Maal, $Ttl = $null)

    $ip = $Maal
    $hostnavn = "-"
    if (-not ($Maal -as [System.Net.IPAddress])) {
        $hostnavn = $Maal
        try {
            $ip = ([System.Net.Dns]::GetHostAddresses($Maal) |
                   Where-Object { $_.AddressFamily -eq 'InterNetwork' } |
                   Select-Object -First 1).IPAddressToString
        } catch { $ip = $null }
    } else {
        try { $hostnavn = [System.Net.Dns]::GetHostEntry($Maal).HostName } catch { }
    }

    if ($ip -and -not $Ttl) {
        try {
            $svar = (New-Object System.Net.NetworkInformation.Ping).Send($ip, 1000)
            if ($svar.Status -eq 'Success' -and $svar.Options) { $Ttl = $svar.Options.Ttl }
        } catch { }
    }

    $adOs = $null
    $kort = ($hostnavn -split "\.")[0].ToUpper()
    if ($kort -and $script:ADComputere.ContainsKey($kort)) {
        $c = $script:ADComputere[$kort]
        $adOs = (("$($c.OperatingSystem) $($c.OperatingSystemVersion)").Trim())
    }

    $porte = @()
    if ($ip) {
        foreach ($p in 22, 135, 445, 3389) {
            if (Test-Port -Maal $ip -Port $p) { $porte += $p }
        }
    }

    [PSCustomObject]@{
        Maal      = $Maal
        IP        = $(if ($ip) { $ip } else { "-" })
        Hostnavn  = $hostnavn
        AdOs      = $(if ($adOs) { $adOs } else { "-" })
        TTL       = $(if ($Ttl) { $Ttl } else { "-" })
        Porte     = $porte
        Vurdering = (Get-Vurdering -AdOs $adOs -Ttl $Ttl -Porte $porte)
    }
}

function Add-UNC {
    param([string]$Kilde, [string]$Sti)
    if ($Sti -and $Sti.StartsWith("\\")) {
        $script:UNCKilder.Add([PSCustomObject]@{ Kilde = $Kilde; Sti = $Sti.Trim() })
    }
}

# ===============================================================================
# SEKTIONER
# ===============================================================================

function Get-SystemInfo {
    Write-Header "SYSTEMINFO"

    $cs   = Get-CimInstance Win32_ComputerSystem
    $os   = Get-CimInstance Win32_OperatingSystem
    $net  = Get-CimInstance Win32_NetworkAdapterConfiguration | Where-Object { $_.IPEnabled }
    $disk = Get-PSDrive C | Select-Object Used, Free

    $rolle = switch ($cs.DomainRole) {
        0 { "Standalone workstation" } 1 { "Workstation i domæne" }
        2 { "Standalone server" }      3 { "Medlemsserver i domæne" }
        4 { "Backup domænecontroller" } 5 { "Primær domænecontroller (PDC)" }
    }

    Write-Item "Computernavn"       $cs.Name
    Write-Item "Domæne"             $cs.Domain
    Write-Item "Rolle"              $rolle
    Write-Item "OS"                 $os.Caption
    Write-Item "OS Build"           $os.BuildNumber
    Write-Item "PowerShell"         $PSVersionTable.PSVersion.ToString()
    Write-Item "RAM (GB)"           ([math]::Round($cs.TotalPhysicalMemory / 1GB, 1))
    Write-Item "Disk C: Brugt"      "$([math]::Round($disk.Used / 1GB, 1)) GB"
    Write-Item "Disk C: Fri"        "$([math]::Round($disk.Free / 1GB, 1)) GB"

    foreach ($n in $net) {
        Write-Seperator
        Write-Item "Netværksadapter" $n.Description
        Write-Item "IPv4 Adresse"    ($n.IPAddress -join ", ")
        Write-Item "Subnet Mask"     ($n.IPSubnet -join ", ")
        Write-Item "Gateway"         ($n.DefaultIPGateway -join ", ")
        Write-Item "DNS Servere"     ($n.DNSServerSearchOrder -join ", ")
    }
}

function Get-PraeciseLastLogon {
    # lastLogon replikeres IKKE mellem DC'er - spørg dem alle og tag den nyeste.
    # (LastLogonDate/lastLogonTimestamp replikeres, men kan halte 9-14 dage bagefter.)
    $resultat = @{}
    $dcs = @(Get-ADDomainController -Filter * -ErrorAction SilentlyContinue)
    foreach ($dc in $dcs) {
        try {
            $brugere = Get-ADUser -Filter * -Server $dc.HostName -Properties lastLogon -ErrorAction Stop
            foreach ($u in $brugere) {
                if ($u.lastLogon -and $u.lastLogon -gt 0) {
                    $t = [DateTime]::FromFileTime($u.lastLogon)
                    if (-not $resultat.ContainsKey($u.SamAccountName) -or $resultat[$u.SamAccountName] -lt $t) {
                        $resultat[$u.SamAccountName] = $t
                    }
                }
            }
        } catch {
            Write-Springer "DC '$($dc.HostName)' svarede ikke - dens lastLogon er ikke medtaget."
        }
    }
    return $resultat
}

function Get-LogonHaendelser {
    # Læser Kerberos-hændelser fra DC'ens Security-log:
    #   4768 = billet (TGT) udstedt -> brugeren er logget på (Windows ELLER Linux i domænet)
    #   4771 = Kerberos pre-auth fejlet -> typisk forkert adgangskode
    param([int]$Dage)

    $data = @{}
    if (-not $script:ErDC) { return $data }

    try {
        $haendelser = @(Get-WinEvent -FilterHashtable @{
            LogName = 'Security'; Id = 4768, 4771; StartTime = (Get-Date).AddDays(-$Dage)
        } -MaxEvents 10000 -ErrorAction Stop)
    } catch {
        if ($_.FullyQualifiedErrorId -notlike "NoMatchingEventsFound*") {
            Write-Springer "Kunne ikke læse Security-loggen: $($_.Exception.Message)"
        }
        return $data
    }

    $dnsCache = @{}
    foreach ($e in $haendelser) {
        $felter = @{}
        foreach ($d in ([xml]$e.ToXml()).Event.EventData.Data) { $felter[$d.Name] = $d.'#text' }

        $bruger = $felter['TargetUserName']
        if (-not $bruger -or $bruger.EndsWith('$')) { continue }   # spring computerkonti over

        $ip = ("$($felter['IpAddress'])" -replace '^::ffff:', '')
        $succes = ($e.Id -eq 4768 -and $felter['Status'] -eq '0x0')

        if (-not $data.ContainsKey($bruger)) {
            $data[$bruger] = [PSCustomObject]@{ Antal = 0; Fejl = 0; Seneste = $null; Maskiner = @() }
        }
        $post = $data[$bruger]

        if ($succes) {
            $post.Antal++
            if (-not $post.Seneste -or $e.TimeCreated -gt $post.Seneste) { $post.Seneste = $e.TimeCreated }

            $maskine = $ip
            if ($ip -eq '::1' -or $ip -eq '127.0.0.1') {
                $maskine = "$env:COMPUTERNAME (lokalt)"
            } elseif ($ip -and $ip -ne '-') {
                if (-not $dnsCache.ContainsKey($ip)) {
                    try   { $dnsCache[$ip] = ([System.Net.Dns]::GetHostEntry($ip).HostName -split "\.")[0] + " ($ip)" }
                    catch { $dnsCache[$ip] = $ip }
                }
                $maskine = $dnsCache[$ip]
            }
            if ($maskine -and $post.Maskiner -notcontains $maskine) { $post.Maskiner += $maskine }
        } else {
            $post.Fejl++
        }
    }
    return $data
}

function Get-ADRapport {
    Write-Header "ACTIVE DIRECTORY"

    if (-not (Test-Modul "ActiveDirectory")) { return }

    try {
        $domain = Get-ADDomain -ErrorAction Stop
        $script:DomaeneFQDN = $domain.DNSRoot
        Write-Item "Domæne FQDN"  $domain.DNSRoot
        Write-Item "NetBIOS Navn" $domain.NetBIOSName
        Write-Item "Forest"       $domain.Forest
        Write-Item "PDC Emulator" $domain.PDCEmulator
        Write-Item "Domæneniveau" $domain.DomainMode
        $dcs = @(Get-ADDomainController -Filter * -ErrorAction SilentlyContinue)
        Write-Item "Domænecontrollere" (($dcs | ForEach-Object { "$($_.HostName) ($($_.IPv4Address))" }) -join ", ")
    } catch {
        Write-Springer "Kunne ikke hente domæneinfo: $($_.Exception.Message)"
        return
    }

    # -- OU'er (sorteret som træ, så under-OU'er står under deres forælder) -----
    Write-SubHeader "Organisationsenheder (OU)"
    try {
        $OUs = @(Get-ADOrganizationalUnit -Filter * -ErrorAction Stop |
                 Sort-Object @{ Expression = {
                     $dele = $_.DistinguishedName -split '(?<!\\),'
                     [array]::Reverse($dele)
                     $dele -join ','
                 } })

        if ($OUs.Count -eq 0) {
            Write-Springer "Ingen OU'er oprettet endnu."
        } else {
            Write-Ok "OU'er fundet: $($OUs.Count)"
            Write-Seperator
            foreach ($ou in $OUs) {
                $dybde  = @($ou.DistinguishedName -split '(?<!\\),' | Where-Object { $_ -like "OU=*" }).Count - 1
                $indryk = "  " * $dybde
                Out-Linje "        $indryk+-- $($ou.Name)" "White"
                Write-Info "$indryk    $($ou.DistinguishedName)"
            }
        }
    } catch {
        Write-Springer "Kunne ikke hente OU'er: $($_.Exception.Message)"
    }

    # -- Computere (viser også Linux/Samba-maskiner der er meldt ind) -----------
    Write-SubHeader "Computere i AD"
    try {
        $computere = @(Get-ADComputer -Filter * -Properties OperatingSystem, OperatingSystemVersion,
                       LastLogonDate, IPv4Address, Enabled -ErrorAction Stop | Sort-Object Name)
        foreach ($c in $computere) { $script:ADComputere[$c.Name.ToUpper()] = $c }

        Write-Ok "Computere fundet: $($computere.Count)"
        Write-Seperator
        foreach ($c in $computere) {
            $osTekst = if ($c.OperatingSystem) { "$($c.OperatingSystem) $($c.OperatingSystemVersion)".Trim() } else { "(OS ikke registreret)" }
            $type = if ($c.OperatingSystem -like "*Windows*") { "Windows" }
                    elseif ($c.OperatingSystem) { "Linux/Unix/Samba" }
                    else { "Ukendt" }
            $sidst = if ($c.LastLogonDate) { $c.LastLogonDate.ToString('dd-MM-yyyy') } else { "aldrig" }
            Out-Linje "        $(Pad $c.Name 18) $(Pad $type 17) $(Pad $c.IPv4Address 16) Sidst: $sidst" "White"
            Write-Info "         OS: $osTekst  |  $($c.DistinguishedName)"
        }
    } catch {
        Write-Springer "Kunne ikke hente computere: $($_.Exception.Message)"
    }

    # -- Logon-data (bruges i brugerlisten nedenfor) ----------------------------
    $praecis = Get-PraeciseLastLogon
    $script:LogonData = Get-LogonHaendelser -Dage $LogonDage

    # -- Brugere ----------------------------------------------------------------
    Write-SubHeader "AD Brugere"
    if ($script:ErDC) {
        Write-Info "'Logget på fra' bygger på DC'ens Security-log (sidste $LogonDage dage)."
    } else {
        Write-Info "Kører ikke på en DC - 'Logget på fra' kræver at scriptet køres på en domænecontroller."
    }
    try {
        $brugere = @(Get-ADUser -Filter * -Properties DisplayName, EmailAddress, HomeDirectory, HomeDrive,
                      ProfilePath, ScriptPath, Enabled, MemberOf, PasswordNeverExpires, PasswordLastSet,
                      LockedOut, LastLogonDate, Created -ErrorAction Stop | Sort-Object SamAccountName)

        if ($brugere.Count -eq 0) {
            Write-Springer "Ingen brugere fundet."
        } else {
            $aldrig = @($brugere | Where-Object { -not $_.LastLogonDate -and -not $praecis.ContainsKey($_.SamAccountName) })
            Write-Ok "Brugere fundet: $($brugere.Count)  (heraf $($aldrig.Count) der aldrig har logget på)"
            Write-Seperator

            foreach ($b in $brugere) {
                $sam = $b.SamAccountName
                $statusTekst = if ($b.Enabled) { "[AKTIV]  " } else { "[DEAKTIV]" }
                $statusFarve = if ($b.Enabled) { "White" } else { "DarkGray" }
                $laast = if ($b.LockedOut) { "  [LÅST]" } else { "" }
                Out-Linje "        $statusTekst $sam$laast" $statusFarve

                if ($b.DisplayName)  { Write-Info "         Navn         : $($b.DisplayName)" }
                if ($b.EmailAddress) { Write-Info "         Email        : $($b.EmailAddress)" }
                if ($b.Created)      { Write-Info "         Oprettet     : $($b.Created.ToString('dd-MM-yyyy HH:mm'))" }

                # Nyeste af lastLogon (alle DC'er) og LastLogonDate
                $sidst = $null
                if ($praecis.ContainsKey($sam)) { $sidst = $praecis[$sam] }
                if ($b.LastLogonDate -and (-not $sidst -or $b.LastLogonDate -gt $sidst)) { $sidst = $b.LastLogonDate }

                if ($sidst) {
                    $dage = (New-TimeSpan -Start $sidst -End (Get-Date)).Days
                    Write-Status "         Sidst logon  : $($sidst.ToString('dd-MM-yyyy HH:mm'))  ($dage dag(e) siden)" "Green" ""
                } else {
                    Write-Status "         Sidst logon  : Aldrig logget på" "Yellow" ""
                }

                if ($script:LogonData.ContainsKey($sam)) {
                    $ld = $script:LogonData[$sam]
                    if ($ld.Antal -gt 0) {
                        Write-Info "         Logget på fra: $($ld.Maskiner -join ', ')  ($($ld.Antal) logon(s))"
                    }
                    if ($ld.Fejl -gt 0) {
                        Write-Status "         Fejlede logons: $($ld.Fejl) (forkert kode o.l.)" "Red" ""
                    }
                }

                if ($b.PasswordLastSet)      { Write-Info "         Kode sat     : $($b.PasswordLastSet.ToString('dd-MM-yyyy HH:mm'))" }
                if ($b.PasswordNeverExpires) { Write-Info "         Kode udløber : Aldrig" }
                if ($b.HomeDirectory) {
                    Write-Info "         Home Folder  : $($b.HomeDrive) $($b.HomeDirectory)"
                    Add-UNC "Home folder ($sam)" $b.HomeDirectory
                }
                if ($b.ProfilePath) {
                    Write-Info "         Profil       : $($b.ProfilePath)"
                    Add-UNC "Roaming profil ($sam)" $b.ProfilePath
                }
                if ($b.ScriptPath)           { Write-Info "         Logon Script : $($b.ScriptPath)" }

                $grupper = ($b.MemberOf | ForEach-Object { ($_ -split '(?<!\\),')[0] -replace '^CN=', '' }) -join ", "
                if ($grupper) { Write-Info "         Grupper      : $grupper  (+ primær gruppe)" }

                Write-Seperator
            }
        }
    } catch {
        Write-Springer "Kunne ikke hente brugere: $($_.Exception.Message)"
    }

    # -- Grupper ----------------------------------------------------------------
    Write-SubHeader "AD Grupper (oprettede)"
    try {
        $standardNavne = @('DnsAdmins', 'DnsUpdateProxy', 'DHCP Users', 'DHCP Administrators',
                           'WinRMRemoteWMIUsers__', 'Protected Users')
        $grupper = @(Get-ADGroup -Filter * -Properties Members, Description, isCriticalSystemObject -ErrorAction Stop |
                    Where-Object {
                        $rid = [int](($_.SID.Value -split '-')[-1])
                        -not $_.isCriticalSystemObject -and
                        $rid -ge 1000 -and
                        $standardNavne -notcontains $_.Name
                    } | Sort-Object Name)

        if ($grupper.Count -eq 0) {
            Write-Springer "Ingen brugerdefinerede grupper oprettet endnu."
        } else {
            Write-Ok "Grupper fundet: $($grupper.Count)"
            Write-Seperator
            foreach ($g in $grupper) {
                $antal = @($g.Members).Count
                Out-Linje "        $($g.Name)  [$($g.GroupCategory) / $($g.GroupScope)]  - $antal medlem(mer)" "White"
                $ouSti = ($g.DistinguishedName -split '(?<!\\),', 2)[1]
                Write-Info "         Placering  : $ouSti"
                if ($g.Description) { Write-Info "         Beskrivelse: $($g.Description)" }
                if ($antal -gt 0) {
                    $navne = $g.Members | ForEach-Object { ($_ -split '(?<!\\),')[0] -replace '^CN=', '' }
                    Write-Info "         Medlemmer  : $($navne -join ', ')"
                }
            }
        }
    } catch {
        Write-Springer "Kunne ikke hente grupper: $($_.Exception.Message)"
    }

    # -- GPO'er -----------------------------------------------------------------
    Write-SubHeader "Group Policy Objects (GPO)"
    if (-not (Get-Module -ListAvailable -Name GroupPolicy)) {
        Write-Springer "GroupPolicy-modul (GPMC) ikke installeret - GPO'er springes over."
        return
    }
    try {
        Import-Module GroupPolicy -ErrorAction Stop
        $gpos = @(Get-GPO -All -ErrorAction Stop | Sort-Object DisplayName)

        if ($gpos.Count -eq 0) {
            Write-Springer "Ingen GPO'er fundet."
            return
        }
        Write-Ok "GPO'er fundet: $($gpos.Count)"
        Write-Seperator
        foreach ($gpo in $gpos) {
            Out-Linje "        $($gpo.DisplayName)" "White"
            Write-Info "         ID        : $($gpo.Id)"
            Write-Info "         Status    : $($gpo.GpoStatus)"
            Write-Info "         Ændret    : $($gpo.ModificationTime.ToString('dd-MM-yyyy HH:mm'))"
            try {
                [xml]$rap = Get-GPOReport -Guid $gpo.Id -ReportType Xml -ErrorAction Stop

                # Links (SOMPath er et XML-element, ikke en attribut)
                $links = @($rap.GPO.LinksTo)
                if ($links.Count -eq 0 -or -not $links[0]) {
                    Write-Status "         Linket til: (ikke linket nogen steder - har ingen effekt)" "Yellow" "[!]"
                } else {
                    foreach ($l in $links) {
                        $til = if ($l.Enabled -eq 'true') { "aktiv" } else { "LINK DEAKTIVERET" }
                        $tvang = if ($l.NoOverride -eq 'true') { ", Enforced" } else { "" }
                        Write-Info "         Linket til: $($l.SOMPath)  ($til$tvang)"
                    }
                }

                # Hvilke typer indstillinger GPO'en indeholder
                foreach ($del in @(@{ Navn = 'Computer'; Node = $rap.GPO.Computer }, @{ Navn = 'Bruger'; Node = $rap.GPO.User })) {
                    if ($del.Node) {
                        $ext = @($del.Node.SelectNodes("*[local-name()='ExtensionData']/*[local-name()='Name']") |
                                 ForEach-Object { $_.InnerText })
                        if ($ext.Count -gt 0) {
                            Write-Info "         $(Pad $del.Navn 9) : $($ext -join ', ')"
                        }
                    }
                }
            } catch {
                Write-Info "         (kunne ikke læse GPO-rapport: $($_.Exception.Message))"
            }

            # Drevtilknytninger (Group Policy Preferences -> Drive Maps)
            $drevFil = "\\$($script:DomaeneFQDN)\SYSVOL\$($script:DomaeneFQDN)\Policies\{$($gpo.Id)}\User\Preferences\Drives\Drives.xml"
            if (Test-Path $drevFil) {
                try {
                    [xml]$drev = Get-Content -LiteralPath $drevFil -Raw
                    foreach ($d in @($drev.Drives.Drive)) {
                        $sti = $d.Properties.path
                        Write-Info "         Drev      : $($d.Properties.letter): -> $sti"
                        Add-UNC "GPO '$($gpo.DisplayName)' drev $($d.Properties.letter):" $sti
                    }
                } catch { }
            }
        }
    } catch {
        Write-Springer "Kunne ikke hente GPO-information: $($_.Exception.Message)"
    }
}

function Get-DHCPRapport {
    Write-Header "DHCP SERVER"

    if (-not (Test-Modul "DhcpServer")) { return }

    try {
        $autoriseret = @(Get-DhcpServerInDC -ErrorAction SilentlyContinue)
        if ($autoriseret.Count -gt 0) {
            Write-Info "Autoriserede DHCP-servere i AD: $(($autoriseret | ForEach-Object { "$($_.DnsName) ($($_.IPAddress))" }) -join ', ')"
        } else {
            Write-Advarsel "Ingen DHCP-servere er autoriseret i AD (en DHCP-server i et domæne uddeler ikke adresser før den er autoriseret)."
        }
    } catch { }

    try {
        $scopes = @(Get-DhcpServerv4Scope -ErrorAction Stop)
    } catch {
        Write-Springer "DHCP-rollen svarer ikke: $($_.Exception.Message)"
        return
    }

    if ($scopes.Count -eq 0) {
        Write-Springer "Ingen DHCP-scopes oprettet endnu."
        return
    }

    Write-Ok "Scopes fundet: $($scopes.Count)"
    Write-Seperator

    foreach ($scope in $scopes) {
        Out-Linje "        Scope: $($scope.Name)" "White"
        Write-Item "Scope ID"       $scope.ScopeId
        Write-Item "Subnet Mask"    $scope.SubnetMask
        Write-Item "Start IP"       $scope.StartRange
        Write-Item "Slut IP"        $scope.EndRange
        Write-Item "Lease Duration" $scope.LeaseDuration
        Write-Item "Status"         $scope.State

        try {
            $stats = Get-DhcpServerv4ScopeStatistics -ScopeId $scope.ScopeId -ErrorAction Stop
            Write-Item "Ledige adresser" $stats.Free
            Write-Item "I brug"          $stats.InUse
            Write-Item "Reserverede"     $stats.Reserved
        } catch { }

        Write-SubHeader "  DHCP Optioner (Scope: $($scope.Name))"
        $opts = @(Get-DhcpServerv4OptionValue -ScopeId $scope.ScopeId -ErrorAction SilentlyContinue)
        if ($opts.Count -eq 0) {
            Write-Info "  Ingen scope-optioner konfigureret"
        } else {
            foreach ($opt in $opts) {
                Write-Info "  Option $("$($opt.OptionId)".PadLeft(3)): $(Pad $opt.Name 20) = $($opt.Value -join ', ')"
            }
        }

        Write-SubHeader "  DHCP Reservationer (Scope: $($scope.Name))"
        $res = @(Get-DhcpServerv4Reservation -ScopeId $scope.ScopeId -ErrorAction SilentlyContinue)
        if ($res.Count -eq 0) {
            Write-Info "  Ingen reservationer oprettet"
        } else {
            foreach ($r in $res) {
                Write-Info "  $(Pad $r.IPAddress 18) MAC: $(Pad $r.ClientId 20) - $($r.Name)"
            }
        }

        Write-SubHeader "  Aktive leases (Scope: $($scope.Name))"
        $leases = @(Get-DhcpServerv4Lease -ScopeId $scope.ScopeId -ErrorAction SilentlyContinue |
                    Where-Object { $_.AddressState -like "Active*" })
        Write-Info "  Aktive leases: $($leases.Count)"
        foreach ($l in $leases | Sort-Object { [version]"$($_.IPAddress)" }) {
            $navn = if ($l.HostName) { $l.HostName } else { "(intet navn)" }
            Write-Info "  $(Pad $l.IPAddress 18) $(Pad $navn 30) $($l.ClientId)"
        }

        Write-Seperator
    }

    Write-SubHeader "Globale DHCP Server Optioner"
    $globalOpts = @(Get-DhcpServerv4OptionValue -ErrorAction SilentlyContinue)
    if ($globalOpts.Count -eq 0) {
        Write-Info "Ingen globale optioner konfigureret"
    } else {
        foreach ($opt in $globalOpts) {
            Write-Info "Option $("$($opt.OptionId)".PadLeft(3)): $(Pad $opt.Name 20) = $($opt.Value -join ', ')"
        }
    }
}

function Get-DNSRapport {
    Write-Header "DNS SERVER"

    if (-not (Test-Modul "DnsServer")) { return }

    try {
        $zoner = @(Get-DnsServerZone -ErrorAction Stop | Where-Object { -not $_.IsAutoCreated -and $_.ZoneName -ne 'TrustAnchors' })
    } catch {
        Write-Springer "DNS-rollen svarer ikke: $($_.Exception.Message)"
        return
    }

    if ($zoner.Count -eq 0) {
        Write-Springer "Ingen DNS-zoner oprettet endnu."
        return
    }

    Write-Ok "DNS Zoner fundet: $($zoner.Count)"
    Write-Seperator

    foreach ($zone in $zoner) {
        $retning = if ($zone.IsReverseLookupZone) { "Reverse" } else { "Forward" }
        Out-Linje "        Zone: $($zone.ZoneName)  ($retning)" "White"
        Write-Item "Type"        $zone.ZoneType
        Write-Item "Dynamisk"    $zone.DynamicUpdate
        Write-Item "AD-integreret" $zone.IsDsIntegrated
        Write-Item "Replication" $zone.ReplicationScope

        try {
            $poster = @(Get-DnsServerResourceRecord -ZoneName $zone.ZoneName -ErrorAction Stop |
                        Where-Object { $_.RecordType -in @("A", "AAAA", "CNAME", "MX", "PTR", "NS", "SRV") } |
                        Sort-Object RecordType, HostName)

            if ($poster.Count -eq 0) {
                Write-Info "  Ingen poster fundet"
            } else {
                foreach ($type in ($poster | Group-Object RecordType)) {
                    Write-Info "  $($type.Name) poster ($($type.Count)):"
                    foreach ($post in $type.Group) {
                        $data = switch ($post.RecordType) {
                            "A"     { $post.RecordData.IPv4Address }
                            "AAAA"  { $post.RecordData.IPv6Address }
                            "CNAME" { $post.RecordData.HostNameAlias }
                            "MX"    { $post.RecordData.MailExchange }
                            "PTR"   { $post.RecordData.PtrDomainName }
                            "NS"    { $post.RecordData.NameServer }
                            "SRV"   { "$($post.RecordData.DomainName):$($post.RecordData.Port)" }
                            default { "-" }
                        }
                        Write-Info "    $(Pad $post.HostName 30) ->  $data"
                    }
                }
            }
        } catch {
            Write-Info "  Kunne ikke hente poster: $($_.Exception.Message)"
        }
        Write-Seperator
    }
}

function Get-SharesRapport {
    Write-Header "DELTE MAPPER (SHARES)"

    # -- Shares på denne server -------------------------------------------------
    Write-SubHeader "SMB Shares på denne server ($env:COMPUTERNAME - Windows)"
    try {
        $shares = @(Get-SmbShare -ErrorAction Stop |
                    Where-Object { $_.Name -notlike "*$" -and $_.Name -notin @("NETLOGON", "SYSVOL") })

        if ($shares.Count -eq 0) {
            Write-Springer "Ingen shares oprettet endnu (ekskl. admin-shares, NETLOGON og SYSVOL)."
        } else {
            Write-Ok "Shares fundet: $($shares.Count)"
            Write-Seperator
            foreach ($share in $shares) {
                Out-Linje "        [$($share.Name)]  ->  \\$env:COMPUTERNAME\$($share.Name)" "White"
                Write-Item "Sti"         $share.Path
                Write-Item "Beskrivelse" $share.Description

                foreach ($a in @(Get-SmbShareAccess -Name $share.Name -ErrorAction SilentlyContinue)) {
                    Write-Info "  SMB Ret: $(Pad $a.AccountName 30) $(Pad $a.AccessControlType 6) $($a.AccessRight)"
                }

                if ($share.Path -and (Test-Path -LiteralPath $share.Path)) {
                    try {
                        $acl = Get-Acl -LiteralPath $share.Path -ErrorAction Stop
                        foreach ($ace in $acl.Access | Where-Object { -not $_.IsInherited }) {
                            Write-Info "  NTFS:    $(Pad $ace.IdentityReference 35) $($ace.FileSystemRights) [$($ace.AccessControlType)]"
                        }
                    } catch { }
                }
                Write-Seperator
            }
        }
    } catch {
        Write-Springer "Kunne ikke hente SMB-shares: $($_.Exception.Message)"
    }

    # -- Find UNC-stier i logon-scripts og drev mappet på denne maskine ---------
    if ($script:DomaeneFQDN) {
        $netlogon = "\\$($script:DomaeneFQDN)\NETLOGON"
        if (Test-Path $netlogon) {
            $scripts = @(Get-ChildItem -LiteralPath $netlogon -Recurse -File -ErrorAction SilentlyContinue |
                         Where-Object { $_.Extension -in '.bat', '.cmd', '.ps1', '.vbs', '.kix' })
            foreach ($f in $scripts) {
                $indhold = Get-Content -LiteralPath $f.FullName -Raw -ErrorAction SilentlyContinue
                foreach ($m in [regex]::Matches("$indhold", '\\\\[A-Za-z0-9._%-]+\\[^\s"''<>|]+')) {
                    Add-UNC "Logon script $($f.Name)" $m.Value
                }
            }
        }
    }
    foreach ($map in @(Get-SmbMapping -ErrorAction SilentlyContinue)) {
        Add-UNC "Drev mappet på $env:COMPUTERNAME ($($map.LocalPath))" $map.RemotePath
    }

    # -- Netværksshares fundet i konfigurationen + hvor de ligger ---------------
    Write-SubHeader "Netværksshares brugt i miljøet (home folders, GPO-drev, logon scripts)"
    if ($script:UNCKilder.Count -eq 0) {
        Write-Springer "Ingen UNC-stier fundet i AD-brugere, GPO-drevtilknytninger eller logon scripts."
        return
    }

    foreach ($k in $script:UNCKilder | Sort-Object Sti, Kilde) {
        Write-Info "$(Pad $k.Sti 45) <- $($k.Kilde)"
    }

    Write-SubHeader "Servere der leverer shares (Windows eller Linux/Samba?)"
    $servere = $script:UNCKilder |
               ForEach-Object { (($_.Sti -replace '^\\\\', '') -split '\\')[0] } |
               Where-Object { $_ -and $_ -notmatch '%' } |
               Sort-Object -Unique

    foreach ($srv in $servere) {
        $kort = ($srv -split '\.')[0]
        if ($script:DomaeneFQDN -and ($srv -eq $script:DomaeneFQDN -or $kort -eq ($script:DomaeneFQDN -split '\.')[0])) {
            Out-Linje "        \\$srv" "White"
            Write-Info "         Type: Domænenavn (DFS-navnerum) - peger videre på domænecontroller/DFS-mål"
            Write-Seperator
            continue
        }
        if ($kort -eq $env:COMPUTERNAME) {
            Out-Linje "        \\$srv" "White"
            Write-Info "         Type: Windows - denne server (se ovenfor)"
            Write-Seperator
            continue
        }

        $info = Get-VaertInfo -Maal $srv
        $farve = if ($info.Vurdering -like "*Windows*") { "Cyan" } elseif ($info.Vurdering -like "*Linux*") { "Yellow" } else { "Gray" }
        Out-Linje "        \\$srv" "White"
        Write-Status "         Type : $($info.Vurdering)" $farve ""
        Write-Info   "         IP   : $($info.IP)   TTL: $($info.TTL)   Åbne porte: $($info.Porte -join ', ')"
        Write-Info   "         AD-OS: $($info.AdOs)"

        if ($info.Porte -contains 445) {
            Write-Info "         Shares på serveren (net view):"
            $nv = & net.exe view "\\$srv" /all 2>&1
            foreach ($linje in $nv) {
                $t = "$linje".TrimEnd()
                if ($t -and $t -notmatch '^-+$') { Write-Info "           $t" }
            }
        } else {
            Write-Advarsel "         Port 445 (SMB) svarer ikke - serveren er slukket eller blokeret af firewall."
        }
        Write-Seperator
    }
}

function Get-LokaleKonti {
    Write-Header "LOKALE KONTI"

    if ($script:ErDC) {
        Write-Springer "Denne server er domænecontroller - den har ingen lokale konti (alt ligger i AD)."
        return
    }

    try {
        $lokBrugere = @(Get-LocalUser -ErrorAction Stop | Sort-Object Name)
        Write-Ok "Lokale brugere: $($lokBrugere.Count)"
        Write-Seperator
        foreach ($lu in $lokBrugere) {
            $statusTekst = if ($lu.Enabled) { "[AKTIV]  " } else { "[DEAKTIV]" }
            $statusFarve = if ($lu.Enabled) { "White" } else { "DarkGray" }
            $sidstLogon  = if ($lu.LastLogon) { $lu.LastLogon.ToString('dd-MM-yyyy HH:mm') } else { "Aldrig" }
            Out-Linje "        $statusTekst $(Pad $lu.Name 25) Sidst logon: $sidstLogon" $statusFarve
        }
    } catch {
        Write-Springer "Kunne ikke hente lokale brugere: $($_.Exception.Message)"
    }

    Write-SubHeader "Lokale Grupper (med medlemmer)"
    foreach ($lg in @(Get-LocalGroup -ErrorAction SilentlyContinue | Sort-Object Name)) {
        try {
            $members = (@(Get-LocalGroupMember -Group $lg.Name -ErrorAction Stop) | ForEach-Object { $_.Name }) -join ", "
        } catch {
            # Get-LocalGroupMember fejler hvis gruppen indeholder forældreløse SID'er - brug ADSI i stedet
            try {
                $members = (([ADSI]"WinNT://./$($lg.Name),group").psbase.Invoke('Members') |
                            ForEach-Object { $_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null) }) -join ", "
            } catch { $members = "-" }
        }
        if ($members) { Write-Info "$(Pad $lg.Name 30) <- $members" }
    }
}

function Get-TjenesterRapport {
    Write-Header "RELEVANTE WINDOWS-TJENESTER"

    $tjenester = @(
        @{ Navn = "NTDS";              Vis = "Active Directory DS"  },
        @{ Navn = "ADWS";              Vis = "AD Web Services"      },
        @{ Navn = "DNS";               Vis = "DNS Server"           },
        @{ Navn = "DHCPServer";        Vis = "DHCP Server"          },
        @{ Navn = "Netlogon";          Vis = "Netlogon"             },
        @{ Navn = "DFSR";              Vis = "DFS Replication"      },
        @{ Navn = "Kdc";               Vis = "Kerberos KDC"         },
        @{ Navn = "W32Time";           Vis = "Windows Time"         },
        @{ Navn = "RpcSs";             Vis = "RPC"                  },
        @{ Navn = "LanmanServer";      Vis = "Server (Filesharing)" },
        @{ Navn = "LanmanWorkstation"; Vis = "Workstation"          },
        @{ Navn = "wuauserv";          Vis = "Windows Update"       }
    )

    Write-Seperator
    foreach ($t in $tjenester) {
        $svc = Get-Service -Name $t.Navn -ErrorAction SilentlyContinue
        if ($svc) {
            if ($svc.Status -eq "Running") {
                Write-Status "$(Pad $t.Vis 30) $($svc.Status)" "Green" "[OK]"
            } else {
                Write-Status "$(Pad $t.Vis 30) $($svc.Status)  (start: $($svc.StartType))" "Red" "[!] "
            }
        } else {
            Write-Status "$(Pad $t.Vis 30) Ikke installeret" "DarkGray" "[-] "
        }
    }
}

function Get-FirewallRapport {
    Write-Header "FIREWALL STATUS"

    try {
        foreach ($p in @(Get-NetFirewallProfile -ErrorAction Stop)) {
            if ($p.Enabled) { Write-Status "$(Pad $p.Name 15) AKTIV" "Green" "[OK]" }
            else            { Write-Status "$(Pad $p.Name 15) DEAKTIVERET" "Red" "[!] " }
        }

        Write-SubHeader "Brugerdefinerede indgående regler"
        # Egne regler har ingen DisplayGroup ($null i PS 5.1) - derfor IsNullOrEmpty
        $regler = @(Get-NetFirewallRule -Direction Inbound -Enabled True -ErrorAction Stop |
                    Where-Object { [string]::IsNullOrEmpty($_.DisplayGroup) } |
                    Sort-Object DisplayName)

        if ($regler.Count -eq 0) {
            Write-Springer "Ingen brugerdefinerede indgående regler fundet"
        } else {
            foreach ($r in $regler) { Write-Info "$(Pad $r.DisplayName 45) [$($r.Action)]" }
        }
    } catch {
        Write-Springer "Kunne ikke hente firewall-info: $($_.Exception.Message)"
    }
}

function ConvertTo-IPTal {
    param([string]$IP)
    $b = ([System.Net.IPAddress]::Parse($IP)).GetAddressBytes()
    [array]::Reverse($b)
    return [int64]([BitConverter]::ToUInt32($b, 0))
}

function ConvertFrom-IPTal {
    param([int64]$Tal)
    $b = [BitConverter]::GetBytes([uint32]$Tal)
    [array]::Reverse($b)
    return ([System.Net.IPAddress]::new($b)).ToString()
}

function Get-NetvaerksPing {
    param([string]$Scope, [string]$SubnetMask)

    Write-Header "NETVÆRKSSCANNING (PING)"

    $tmp = $null
    if (-not [System.Net.IPAddress]::TryParse($Scope, [ref]$tmp) -or
        -not [System.Net.IPAddress]::TryParse($SubnetMask, [ref]$tmp)) {
        Write-Advarsel "Ugyldig IP-adresse eller subnet mask ('$Scope' / '$SubnetMask') - scanning springes over."
        return
    }

    $ipTal    = ConvertTo-IPTal $Scope
    $maskeTal = ConvertTo-IPTal $SubnetMask
    $netTal   = $ipTal -band $maskeTal
    $bcTal    = $netTal + (4294967295 - $maskeTal)
    $antal    = $bcTal - $netTal - 1

    Write-Info "Netværksadresse  : $(ConvertFrom-IPTal $netTal)"
    Write-Info "Broadcast        : $(ConvertFrom-IPTal $bcTal)"
    Write-Info "Subnet Mask      : $SubnetMask"
    Write-Info "Mulige hosts     : $antal"

    if ($antal -lt 1) { Write-Advarsel "Ingen host-adresser i dette subnet."; return }
    if ($antal -gt 4094) {
        Write-Advarsel "Subnettet er for stort til at scanne ($antal adresser). Brug fx 255.255.255.0."
        return
    }

    Write-Info "Pinger alle adresser parallelt - vent venligst..."
    Write-Info "OBS: Windows-klienter svarer ofte ikke på ping (firewall), selvom de er tændt."
    Write-Seperator

    $adresser = @(for ($n = $netTal + 1; $n -lt $bcTal; $n++) { ConvertFrom-IPTal $n })
    $svarede = [System.Collections.Generic.List[object]]::new()

    for ($i = 0; $i -lt $adresser.Count; $i += 128) {
        $slut  = [Math]::Min($i + 127, $adresser.Count - 1)
        $batch = foreach ($ip in $adresser[$i..$slut]) {
            [PSCustomObject]@{ IP = $ip; Opgave = (New-Object System.Net.NetworkInformation.Ping).SendPingAsync($ip, 1000) }
        }
        try { [System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($batch | ForEach-Object { $_.Opgave })) } catch { }
        foreach ($o in $batch) {
            if ($o.Opgave.Status -eq 'RanToCompletion' -and $o.Opgave.Result.Status -eq 'Success') {
                $ttl = $null
                if ($o.Opgave.Result.Options) { $ttl = $o.Opgave.Result.Options.Ttl }
                $svarede.Add([PSCustomObject]@{ IP = $o.IP; TTL = $ttl })
            }
        }
    }

    Write-Ok "Online hosts: $($svarede.Count)"
    Write-Seperator
    foreach ($s in $svarede) {
        $info  = Get-VaertInfo -Maal $s.IP -Ttl $s.TTL
        $farve = if ($info.Vurdering -like "*Windows*") { "Cyan" } elseif ($info.Vurdering -like "*Linux*") { "Yellow" } else { "Gray" }
        Write-Host "        $(Pad $info.IP 17) $(Pad $info.Vurdering 40) $($info.Hostnavn)" -ForegroundColor $farve
        $script:RapportBuffer.Add("        $(Pad $info.IP 17) $(Pad $info.Vurdering 40) $($info.Hostnavn)")
        Write-Info "                  TTL: $($info.TTL)  Porte: $($info.Porte -join ', ')  AD-OS: $($info.AdOs)"
    }
}

# --- Gem rapport ---------------------------------------------------------------

function Gem-Rapport {
    $navn    = if ($script:DomaeneFQDN) { $script:DomaeneFQDN } else { $env:COMPUTERNAME }
    $sikkert = $navn -replace '[\\/:*?"<>|]', '_'
    $sti     = Join-Path ([Environment]::GetFolderPath('Desktop')) "${sikkert}_ServerRapport.txt"

    try {
        $utf8Bom = New-Object System.Text.UTF8Encoding $true
        [System.IO.File]::WriteAllLines($sti, $script:RapportBuffer, $utf8Bom)
        Write-Host ""
        Write-Host "  Rapport gemt: $sti" -ForegroundColor Green
    } catch {
        Write-Advarsel "Kunne ikke gemme rapport: $($_.Exception.Message)"
    }
}

# ===============================================================================
# HOVED
# ===============================================================================

Clear-Host

$velkomstLinjer = @(
    "",
    "  ##################################################",
    "  #                                                #",
    "  #       MILJØ-RAPPORT  -  ELEV SERVER            #",
    "  #     Syddansk Erhvervsskole Vejle               #",
    "  #              IT & Data                         #",
    "  #                                                #",
    "  ##################################################",
    "",
    "  Dato  : $(Get-Date -Format 'dd-MM-yyyy HH:mm')",
    "  Server: $env:COMPUTERNAME",
    ""
)
foreach ($l in $velkomstLinjer) {
    Write-Host $l -ForegroundColor Cyan
    $script:RapportBuffer.Add($l)
}

$useScope = Read-Host "  Angiv dit DHCP Scope IP (fx 192.168.10.0) [Enter for at springe over]"
$useMask  = ""
if ($useScope) {
    $useMask = Read-Host "  Angiv Subnet Mask (fx 255.255.255.0) [Enter = 255.255.255.0]"
    if (-not $useMask) { $useMask = "255.255.255.0" }
}

Get-SystemInfo
Get-ADRapport
Get-DHCPRapport
Get-DNSRapport
Get-SharesRapport
Get-LokaleKonti
Get-TjenesterRapport
Get-FirewallRapport
if ($useScope) {
    Get-NetvaerksPing -Scope $useScope -SubnetMask $useMask
}

$slutLinjer = @(
    "",
    "  ##################################################",
    "  #              RAPPORT AFSLUTTET                 #",
    "  ##################################################",
    ""
)
foreach ($l in $slutLinjer) {
    Write-Host $l -ForegroundColor Cyan
    $script:RapportBuffer.Add($l)
}

$gem = Read-Host "  Vil du gemme rapporten som .txt fil på skrivebordet? (J/N)"
if ($gem -match "^[JjYy]") {
    Gem-Rapport
}
