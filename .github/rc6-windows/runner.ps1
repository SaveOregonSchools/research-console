# This script is exclusively for one disposable hosted workflow and its two synthetic services.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:HOSTED_RUNNER -cne 'github-hosted' -or $env:GITHUB_ACTIONS -cne 'true' -or
    $env:GITHUB_REPOSITORY -cne 'SaveOregonSchools/research-console' -or $env:GITHUB_EVENT_NAME -cne 'push' -or
    $env:GITHUB_REF -cne 'refs/heads/verify-rc6-windows-services' -or $env:GITHUB_JOB -cne 'rehearsal' -or
    $env:RUNNER_OS -cne 'Windows' -or $env:RUNNER_ARCH -cne 'X64' -or $env:ImageOS -notmatch '^win(dows-)?(20)?25(-.*)?$' -or
    $env:RUNNER_TEMP -notmatch '^[CD]:\\a\\_temp$' -or $env:GITHUB_RUN_ID -notmatch '^[0-9]+$') {
    throw 'Requires the dedicated GitHub-hosted windows-2025 workflow'
}
$os = Get-CimInstance -ClassName Win32_OperatingSystem -Property ProductType,BuildNumber
if ($os.ProductType -ne 3 -or $os.BuildNumber -ne '26100' -or -not [Environment]::Is64BitProcess -or
    -not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Unexpected runner OS or role' }

$parent = (Resolve-Path -LiteralPath $env:RUNNER_TEMP).ProviderPath
if ($parent -ne $env:RUNNER_TEMP -or (Get-Item -LiteralPath $parent).LinkType) { throw 'Unexpected runner folder' }
$tag = 'rc6ci-' + [Guid]::NewGuid().ToString('N').Substring(0,12)
$root = Join-Path $parent $tag
$roles = @('Accounts','Reports')
$ports = @{Accounts=5190; Reports=15250}
$created = @{}
$sids = @{}
$edge = $null
$sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
$aclTool = Join-Path ([Environment]::SystemDirectory) 'icacls.exe'
$python = (Get-Command python.exe -CommandType Application | Select-Object -First 1).Source

function Assert-TestRoot {
    if ((Split-Path -Parent $root) -ne $parent -or (Split-Path -Leaf $root) -cne $tag -or
        $tag -cnotmatch '^rc6ci-[a-f0-9]{12}$' -or (Resolve-Path -LiteralPath $root).ProviderPath -ne $root -or
        (Get-Item -LiteralPath $root).LinkType) { throw 'Unexpected test root' }
}

function New-TestIssuer {
    Assert-TestRoot
    $ca = [Security.Cryptography.RSA]::Create(2048)
    $key = [Security.Cryptography.RSA]::Create(2048)
    $issuer = $leaf = $null
    try {
        $now = [DateTimeOffset]::UtcNow
        $hash = [Security.Cryptography.HashAlgorithmName]::SHA256
        $padding = [Security.Cryptography.RSASignaturePadding]::Pkcs1
        $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Ephemeral CI issuer',$ca,$hash,$padding)
        $ski = [Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new($request.PublicKey,$false)
        $request.CertificateExtensions.Add($ski)
        $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true,$true,0,$true))
        $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new('KeyCertSign,CrlSign',$true))
        $issuer = $request.CreateSelfSigned($now.AddMinutes(-5),$now.AddHours(2))
        $req = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=console.invalid',$key,$hash,$padding)
        $san = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
        $san.AddDnsName('console.invalid')
        $req.CertificateExtensions.Add($san.Build())
        $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false,$false,0,$true))
        $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new('DigitalSignature,KeyEncipherment',$true))
        $oids = [Security.Cryptography.OidCollection]::new()
        [void]$oids.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.1'))
        $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids,$false))
        $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new($req.PublicKey,$false))
        $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509AuthorityKeyIdentifierExtension]::CreateFromSubjectKeyIdentifier($ski))
        $leaf = $req.Create($issuer,$now.AddMinutes(-1),$now.AddHours(1),[byte[]]@(2))
        [IO.File]::WriteAllText("$root\ca.crt",$issuer.ExportCertificatePem(),[Text.Encoding]::ASCII)
        [IO.File]::WriteAllText("$root\tls.crt",$leaf.ExportCertificatePem(),[Text.Encoding]::ASCII)
        [IO.File]::WriteAllText("$root\private\tls.key",$key.ExportPkcs8PrivateKeyPem(),[Text.Encoding]::ASCII)
    } finally {
        if ($null -ne $leaf) { $leaf.Dispose() }
        if ($null -ne $issuer) { $issuer.Dispose() }
        $key.Dispose()
        $ca.Dispose()
    }
}

function Set-TestDirectory([string]$Folder, [string[]]$Identities, [string]$Access = 'ReadAndExecute') {
    Assert-TestRoot
    if (($Folder -ne $root -and -not $Folder.StartsWith($root+'\')) -or
        (Resolve-Path -LiteralPath $Folder).ProviderPath -ne $Folder -or
        (Get-Item -LiteralPath $Folder).LinkType) { throw 'Unexpected test subdirectory' }
    $permissions = [Security.AccessControl.DirectorySecurity]::new()
    $permissions.SetAccessRuleProtection($true, $false)
    $permissions.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    foreach ($sid in @('S-1-5-32-544','S-1-5-18') + $Identities) {
        $right = if ($sid -in $Identities) { $Access } else { 'FullControl' }
        $permissions.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid),$right,'ContainerInherit, ObjectInherit','None','Allow'))
    }
    Set-Acl -LiteralPath $Folder -AclObject $permissions
    if ($Folder -ne $root -and (Get-ChildItem -Force -LiteralPath $Folder | Select-Object -First 1)) {
        # Python can create protected subfolders. Normalize only our freshly created tree.
        & $aclTool ($Folder+'\*') /reset /T /Q | Out-Null
        if ($LASTEXITCODE) { throw 'Cannot reset test child permissions' }
        & $aclTool $Folder /setowner '*S-1-5-32-544' /T /Q | Out-Null
        if ($LASTEXITCODE) { throw 'Cannot set trusted test owner' }
    }
}

function Get-TestService([string]$Role) {
    if ($Role -notin $roles -or -not $created.ContainsKey($Role)) { throw 'Not our test service' }
    $item = Get-CimInstance -ClassName Win32_Service -Filter "Name='$tag-$Role'"
    if ($item -and ($item.PathName -ne $created[$Role] -or $item.StartName -ne "NT SERVICE\$tag-$Role")) {
        throw 'Unexpected service registration'
    }
    return $item
}

function Get-TestListener([int]$Port) {
    Get-NetTCPConnection -State Listen | Where-Object LocalPort -eq $Port
}

function Show-TestPhase([string]$Role) {
    $file = Join-Path $root "$Role\temp\phase"
    $phase = 'before-host-entry'
    if ((Test-Path -LiteralPath $file -PathType Leaf) -and (Get-Item -LiteralPath $file).Length -le 64) {
        $raw = Get-Content -LiteralPath $file -Raw
        if ($raw -cmatch '^(host-job|probe-launch|file-allow|file-deny|installed-acl|tls-context|tls-connect|tls-handshake|tls-http|worker-launch|worker-running|worker-exit--?[0-9]{1,10})$') {
            $phase = $raw
        }
    }
    Write-Host "$Role last startup phase: $phase"
}

function Confirm-TestWorker([string]$Role) {
    $port = $ports[$Role]
    $svc = Get-TestService $Role
    $bound = @(Get-TestListener $port)
    if ($svc.State -ne 'Running' -or $bound.Count -ne 1 -or $bound[0].LocalAddress -ne '127.0.0.1') {
        throw 'Unexpected worker or listener state'
    }
    $number = $bound[0].OwningProcess
    for ($depth=0; $depth -lt 8; $depth++) {
        $p = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$number"
        $owner = Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid
        if ($owner.ReturnValue -ne 0 -or $p.SessionId -ne 0 -or $owner.Sid -ne $sids[$Role] -or
            ($depth -eq 0 -and $p.Name -ne 'python.exe')) { throw 'Unexpected service process or identity' }
        if ($number -eq $svc.ProcessId) { break }
        $number = $p.ParentProcessId
    }
    if ($number -ne $svc.ProcessId) { throw 'Listener is not descended from its service host' }
    $account = $Role -eq 'Accounts'
    $uri = if ($account) { '/usermgr/health' } else { '/' }
    $wanted = if ($account) { 200 } else { 403 }
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $handler.UseProxy = $false
    $handler.UseCookies = $false
    $client = [Net.Http.HttpClient]::new($handler)
    try {
        $client.Timeout = [TimeSpan]::FromSeconds(8)
        $client.DefaultRequestHeaders.Host = if ($account) { 'console.invalid' } else { 'console.invalid:8453' }
        $response = $client.GetAsync("http://127.0.0.1:$port$uri").GetAwaiter().GetResult()
        if ([int]$response.StatusCode -ne $wanted -or $response.Headers.Contains('Set-Cookie')) {
            throw 'Worker returned unexpected status or cookie'
        }
        $response.Dispose()
    } finally { $client.Dispose() }
    Write-Host "PASS $Role Session 0 ancestry and identity, isolated ACLs, pinned test HTTPS, loopback HTTP $wanted"
}

function Start-TestWorker([string]$Role) {
    if ((Get-TestService $Role).State -ne 'Stopped' -or (Get-TestListener $ports[$Role])) {
        throw 'Test service or port already in use'
    }
    & $sc start "$tag-$Role"
    if ($LASTEXITCODE) { throw "Cannot start $Role" }
    $limit = [DateTime]::UtcNow.AddSeconds(90)
    while ([DateTime]::UtcNow -lt $limit) {
        $state = (Get-TestService $Role).State
        if ($state -eq 'Stopped') { throw "$Role stopped during startup" }
        if ($state -eq 'Running' -and (Get-TestListener $ports[$Role])) { Confirm-TestWorker $Role; return }
        Start-Sleep -Milliseconds 400
    }
    throw "$Role startup timed out"
}

function Stop-TestWorker([string]$Role) {
    $limit = [DateTime]::UtcNow.AddSeconds(60)
    $requested = $false
    while ([DateTime]::UtcNow -lt $limit) {
        $svc = Get-TestService $Role
        if (-not $svc) { return }
        if ($svc.State -eq 'Running' -and -not $requested) {
            & $sc stop "$tag-$Role" | Out-Null
            if ($LASTEXITCODE) { throw "Cannot stop $Role" }
            $requested = $true
        } elseif ($svc.State -eq 'Stopped' -and -not (Get-TestListener $ports[$Role])) {
            Write-Host "PASS $Role stopped and listener released"
            return
        }
        Start-Sleep -Milliseconds 400
    }
    throw "$Role stop timed out"
}

foreach ($role in $roles) {
    if ((Get-TestListener $ports[$role]) -or (Get-CimInstance -ClassName Win32_Service -Filter "Name='$tag-$role'")) {
        throw 'Pre-existing listener or registration'
    }
}
New-Item -ItemType Directory -Path $root | Out-Null
try {
    Set-TestDirectory $root @()
    foreach ($dir in 'Accounts','Reports','private','Accounts\temp','Reports\temp') {
        New-Item -ItemType Directory -Path (Join-Path $root $dir) | Out-Null
    }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'fixture.py') -Destination $root
    $compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    & $compiler /nologo /platform:x64 /target:exe /reference:System.ServiceProcess.dll "/out:$root\Host.exe" (Join-Path $PSScriptRoot 'TestService.cs')
    if ($LASTEXITCODE) { throw 'Cannot compile the disposable service host' }
    Invoke-WebRequest -Uri 'https://github.com/SaveOregonSchools/research-console/releases/download/v1.0-rc.6/ResearchConsole-v1.0-rc.6.pyz' -OutFile "$root\private\release.pyz" -TimeoutSec 120
    & $python -IBS "$root\fixture.py" prepare
    if ($LASTEXITCODE) { throw 'Offline guest setup failed' }
    New-TestIssuer
    if (Get-ChildItem -LiteralPath $root -Recurse -Force -Attributes ReparsePoint) { throw 'Unexpected redirected path' }
    New-Item -ItemType File -Path "$root\Reports\cases\fixture" | Out-Null

    foreach ($role in $roles) {
        $name = "$tag-$role"
        $path = "$root\Host.exe $role"
        & $sc create $name type= own start= demand binPath= $path obj= "NT SERVICE\$name"
        if ($LASTEXITCODE) { throw "Cannot register $role" }
        $created[$role] = $path
        $sids[$role] = [Security.Principal.NTAccount]::new('NT SERVICE',$name).Translate(
            [Security.Principal.SecurityIdentifier]).Value
        if ($sids[$role] -notmatch '^S-1-5-80-') { throw 'Unexpected virtual account' }
    }
    if ($sids.Accounts -eq $sids.Reports) { throw 'Service identities overlap' }
    Set-TestDirectory "$root\private" @()
    foreach ($role in $roles) {
        Set-TestDirectory "$root\$role" @($sids[$role])
        Set-TestDirectory "$root\$role\temp" @($sids[$role]) 'Modify'
    }
    Set-TestDirectory "$root\Accounts\site\client" @()
    Set-TestDirectory "$root\Accounts\site\accounts" @($sids.Accounts) 'Modify'
    Set-TestDirectory "$root\Reports\cases" @($sids.Reports) 'Modify'
    Set-TestDirectory "$root\console" @($sids.Accounts,$sids.Reports)
    Set-TestDirectory $root @($sids.Accounts,$sids.Reports)

    $edge = Start-Process -FilePath $python -ArgumentList @('-IBS',"$root\fixture.py",'edge') -WindowStyle Hidden -PassThru
    $limit = [DateTime]::UtcNow.AddSeconds(20)
    while (-not (Test-Path -LiteralPath "$root\port")) {
        if ($edge.HasExited -or [DateTime]::UtcNow -ge $limit) { throw 'Loopback fixture failed' }
        Start-Sleep -Milliseconds 300
    }
    foreach ($role in $roles) { Start-TestWorker $role }
    foreach ($role in 'Reports','Accounts') { Stop-TestWorker $role }
    foreach ($role in $roles) { Start-TestWorker $role }
    if ((Get-Item -LiteralPath "$root\Reports\cases\fixture").Length -ne 10) { throw 'Write probe did not persist' }
    Write-Host 'PASS fresh service starts and persisted synthetic case-directory writes'
} catch {
    foreach ($role in $created.Keys) {
        try { Show-TestPhase $role } catch { Write-Warning 'Test phase unavailable' }
    }
    throw
} finally {
    $failed = $false
    foreach ($role in 'Reports','Accounts') {
        if (-not $created.ContainsKey($role)) { continue }
        try {
            Stop-TestWorker $role
            if (Get-TestService $role) {
                & $sc delete "$tag-$role" | Out-Null
                if ($LASTEXITCODE) { throw 'Delete failed' }
                $limit = [DateTime]::UtcNow.AddSeconds(15)
                while (Get-TestService $role) {
                    if ([DateTime]::UtcNow -ge $limit) { throw 'Service pending deletion' }
                    Start-Sleep -Milliseconds 300
                }
            }
        } catch { $failed = $true; Write-Warning "Cleanup check failed for $role" }
    }
    Assert-TestRoot
    if ($null -ne $edge) {
        New-Item -ItemType File -Path "$root\finished" | Out-Null
        if (-not $edge.WaitForExit(10000)) { $edge.Kill(); $edge.WaitForExit(); $failed = $true }
        if ($edge.ExitCode -ne 0) { $failed = $true }
        $edge.Dispose()
    }
    if (Get-ChildItem -LiteralPath $root -Recurse -Force -Attributes ReparsePoint) { throw 'Refusing redirected cleanup' }
    Remove-Item -LiteralPath $root -Recurse -Force
    if ($failed -or (Test-Path -LiteralPath $root)) { throw 'Disposable site cleanup incomplete' }
    Write-Host 'PASS any test services removed and temporary site deleted'
}
