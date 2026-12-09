param(
    [Parameter(Mandatory = $true)][string]$userName,
    [string]$exePath = "Cybersecure\bin\Debug\Cybersecure.exe",
    [string]$honeyName = "admin_backup"
)

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type -AssemblyName System.Data
Add-Type -Namespace bot -Name win32 -MemberDefinition @'
[DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "SendMessageW")]
public static extern IntPtr sendText(IntPtr handle, int message, IntPtr wParam, string lParam);
[DllImport("user32.dll", EntryPoint = "PostMessageW")]
public static extern bool postKey(IntPtr handle, int message, IntPtr wParam, IntPtr lParam);
'@

$ErrorActionPreference = "Stop"
$process = $null
trap {
    if ($process) {
        Stop-Process -Id $process.Id -ErrorAction SilentlyContinue
    }
    break
}

$connectionString = "Server=(localdb)\mssqllocaldb;Database=Cybersecure;Trusted_Connection=True;"

function getValue($query) {
    $conn = New-Object System.Data.SqlClient.SqlConnection($connectionString)
    $conn.Open()
    $cmd = $conn.CreateCommand()
    $cmd.CommandText = $query
    $result = $cmd.ExecuteScalar()
    $conn.Close()
    return $result
}

function findElement($id) {
    $controls = @{
        "btnLogin"    = @("BUTTON", 0)
        "btnShowCode" = @("BUTTON", 1)
        "txtPassword" = @("EDIT", 0)
        "txtUsername" = @("EDIT", 1)
        "txtCaptcha"  = @("EDIT", 2)
        "txtWebsite"  = @("EDIT", 3)
    }
    $type, $index = $controls[$id]
    $found = @($script:window.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition) | Where-Object { $_.Current.ClassName -like "WindowsForms10.$type.*" })
    if ($null -eq $found[$index]) {
        throw "Nie znaleziono kontrolki $id"
    }
    return $found[$index]
}

function setText($id, $text) {
    $element = findElement $id
    if ($element.Current.IsEnabled) {
        $handle = [IntPtr]$element.Current.NativeWindowHandle
        [bot.win32]::sendText($handle, 0x000C, [IntPtr]::Zero, $text) | Out-Null
    }
}

function click($id) {
    $handle = [IntPtr](findElement $id).Current.NativeWindowHandle
    [bot.win32]::postKey($handle, 0x0100, [IntPtr]0x20, [IntPtr]::Zero) | Out-Null
    [bot.win32]::postKey($handle, 0x0101, [IntPtr]0x20, [IntPtr]::Zero) | Out-Null
}

function countEvents($type) {
    return [int](getValue "SELECT COUNT(*) FROM SecurityEvents WHERE EventType = '$type' AND Id > $script:startId")
}

function login($user, $trap) {
    setText "txtUsername" $user
    setText "txtPassword" "botPassword123!"
    setText "txtWebsite" $trap
    click "btnShowCode"
    Start-Sleep -Seconds 4
    setText "txtCaptcha" "AAAAA"
    click "btnLogin"
    Start-Sleep -Seconds 2
}

$process = Start-Process $exePath -PassThru
$condition = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ProcessIdProperty, $process.Id)
$window = $null
for ($i = 0; $i -lt 30 -and $null -eq $window; $i++) {
    Start-Sleep -Seconds 1
    $window = [System.Windows.Automation.AutomationElement]::RootElement.FindFirst([System.Windows.Automation.TreeScope]::Children, $condition)
}
if ($null -eq $window) {
    throw "Nie znaleziono okna logowania"
}

$startId = [int](getValue "SELECT ISNULL(MAX(Id), 0) FROM SecurityEvents")
$maxAttempts = [int](getValue "SELECT MaxLoginAttempts FROM SystemSettings WHERE Id = 1")

login $userName "http://spam.example"
login $honeyName ""
for ($i = 0; $i -le $maxAttempts; $i++) {
    login $userName ""
}

$dnsStatus = "NIE (brak tokenu)"
$baitPath = Join-Path (Split-Path $exePath) "backup_users.sql"
if ((Get-Content $baitPath -Raw) -match "@server = N'([^']+)'") {
    $dnsHost = $matches[1]
    if ($dnsHost -notlike "WSTAW*") {
        Resolve-DnsName $dnsHost -ErrorAction SilentlyContinue | Out-Null
        $dnsStatus = "TAK (sprawdz e-mail z alertem)"
    }
}

function status($type) {
    $count = countEvents $type
    if ($count -gt 0) {
        return "TAK ($count)"
    }
    return "NIE"
}

@(
    [pscustomobject]@{ zabezpieczenie = "Pulapka na boty"; zadzialalo = status "pulapkaNaBota" }
    [pscustomobject]@{ zabezpieczenie = "Konto-pulapka"; zadzialalo = status "kontoPulapka" }
    [pscustomobject]@{ zabezpieczenie = "CAPTCHA (test pamieci)"; zadzialalo = status "captcha" }
    [pscustomobject]@{ zabezpieczenie = "Limit blednych logowan"; zadzialalo = status "blokada" }
    [pscustomobject]@{ zabezpieczenie = "Token DNS w zrzucie bazy"; zadzialalo = $dnsStatus }
    [pscustomobject]@{ zabezpieczenie = "reCAPTCHA przy zmianie hasla"; zadzialalo = "NIETESTOWANE (bot sie nie zalogowal)" }
) | Format-Table -AutoSize

Write-Host "Udane logowania bota: $(countEvents "logowanie")"
Stop-Process -Id $process.Id