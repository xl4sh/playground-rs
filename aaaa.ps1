# 1. Native API (ole32.dll) 직접 호출을 위한 C# 클래스 인라인 컴파일
$ComExecCode = @"
using System;
using System.Runtime.InteropServices;

public class ComExec {
    [DllImport("ole32.dll")]
    public static extern int CoInitialize(IntPtr pvReserved);

    [DllImport("ole32.dll")]
    public static extern void CoUninitialize();

    [DllImport("ole32.dll", ExactSpelling = true, PreserveSig = true)]
    public static extern int CoCreateInstance(
        [In, MarshalAs(UnmanagedType.LPStruct)] Guid rclsid,
        IntPtr pUnkOuter,
        uint dwClsContext,
        [In, MarshalAs(UnmanagedType.LPStruct)] Guid riid,
        out IntPtr ppv);

    public static int Trigger(string clsidStr) {
        Guid clsid = new Guid(clsidStr);
        // IUnknown 인터페이스 GUID (모든 COM 객체의 기본)
        Guid iid_IUnknown = new Guid("00000000-0000-0000-C000-000000000046");
        IntPtr ppv = IntPtr.Zero;

        // 1. COM 라이브러리 초기화
        CoInitialize(IntPtr.Zero);
        
        // 2. CoCreateInstance 호출 (CLSCTX_ALL = 0x17)
        int hr = CoCreateInstance(clsid, IntPtr.Zero, 0x17, iid_IUnknown, out ppv);
        
        // 3. 포인터 해제 및 COM 종료
        if (ppv != IntPtr.Zero) {
            Marshal.Release(ppv);
        }
        CoUninitialize();
        
        return hr;
    }
}
"@
Add-Type -TypeDefinition $ComExecCode

# 2. 고속 스캐너 로직 (이전과 동일)
$targetSIDs = @("WD", "AU", "AN", "IU", "NU")
$results = @()

Write-Host "[*] 스캐닝 중..." -ForegroundColor Yellow
$hklm = [Microsoft.Win32.Registry]::LocalMachine
$appIdBase = $hklm.OpenSubKey("SOFTWARE\Classes\AppID")
$clsidBase = $hklm.OpenSubKey("SOFTWARE\Classes\CLSID")

$vulnAppIds = @{}
foreach ($appId in $appIdBase.GetSubKeyNames()) {
    $key = $appIdBase.OpenSubKey($appId)
    if ($null -ne $key) {
        $launchPerm = $key.GetValue("LaunchPermission")
        if ($null -ne $launchPerm) {
            try {
                $sd = New-Object System.Security.AccessControl.RawSecurityDescriptor($launchPerm, 0)
                $sddl = $sd.GetSddlForm("All")
                $isVuln = $false; $matched = @(); $permHex = ""
                foreach ($sid in $targetSIDs) {
                    if ($sddl -match "\(A;;(0x[0-9a-fA-F]+|[A-Z]+);;;$sid\)") {
                        $isVuln = $true; $matched += $sid; $permHex = $matches[1]
                    }
                }
                if ($isVuln) {
                    $appName = $key.GetValue("")
                    if ([string]::IsNullOrWhiteSpace($appName)) { $appName = "Unknown" }
                    
                    $runAs = $key.GetValue("RunAs")
                    $localService = $key.GetValue("LocalService")
                    $runIdentity = "Launching User"
                    if ($null -ne $runAs) { $runIdentity = if ($runAs -eq "Interactive User") {"Interactive User"} else {"User: $runAs"} }
                    elseif ($null -ne $localService) { $runIdentity = "Service: $localService" }

                    $vulnAppIds[$appId] = @{ AppName = $appName; SIDs = ($matched -join ","); Perm = $permHex; ID = $runIdentity }
                }
            } catch {}
        }
        $key.Close()
    }
}

$vulnClsidMap = @{} 
foreach ($clsid in $clsidBase.GetSubKeyNames()) {
    $key = $clsidBase.OpenSubKey($clsid)
    if ($null -ne $key) {
        $appIdVal = $key.GetValue("AppID")
        if ($null -ne $appIdVal -and $vulnAppIds.ContainsKey($appIdVal)) {
            $filePath = "No File Path Found"
            $ls32 = $key.OpenSubKey("LocalServer32")
            if ($null -ne $ls32) { $val = $ls32.GetValue(""); if ($val) { $filePath = $val }; $ls32.Close() }
            else {
                $inproc = $key.OpenSubKey("InprocServer32")
                if ($null -ne $inproc) { $val = $inproc.GetValue(""); if ($val) { $filePath = $val }; $inproc.Close() }
            }
            if (-not $vulnClsidMap.ContainsKey($appIdVal)) { $vulnClsidMap[$appIdVal] = @() }
            $vulnClsidMap[$appIdVal] += [PSCustomObject]@{ CLSID = $clsid; FilePath = $filePath }
        }
        $key.Close()
    }
}

foreach ($appId in $vulnAppIds.Keys) {
    $info = $vulnAppIds[$appId]; $mapped = $vulnClsidMap[$appId]
    if ($null -ne $mapped) {
        foreach ($m in $mapped) {
            $results += [PSCustomObject]@{ AppID = $appId; CLSID = $m.CLSID; AppName = $info.AppName; Identity = $info.ID; FilePath = $m.FilePath }
        }
    }
}
$appIdBase.Close(); $clsidBase.Close()

# 3. 팝업창에서 타겟 선택 (-PassThru)
$selected = $results | Out-GridView -Title "Select a DCOM Object to Execute" -PassThru

if ($null -ne $selected) {
    $targetClsid = $selected.CLSID
    $targetAppId = $selected.AppID
    Write-Host "`n[+] 타겟 선택 완료: $($selected.AppName)" -ForegroundColor Cyan
    Write-Host "[*] CoCreateInstance 호출 중... (CLSID: $targetClsid)"
    
    # 4. Native API Trigger
    $hr = [ComExec]::Trigger($targetClsid)
    
    if ($hr -eq 0 -or $hr -eq 1) { # S_OK or S_FALSE
        Write-Host "[+] 객체 생성 성공 (HRESULT: 0x$($hr.ToString('X8')))`n" -ForegroundColor Green
        
        # 프로세스 생성을 기다리기 위한 미세한 딜레이
        Start-Sleep -Milliseconds 500 

        # 5. 생성된 프로세스의 PID 역추적
        $pidFound = $null
        $procName = ""

        # 케이스 1: DLL (dllhost.exe 대리자 프로세스)
        # 커맨드라인에 /Processid:{AppID} 가 포함된 dllhost를 찾음
        $surrogate = Get-CimInstance Win32_Process -Filter "Name = 'dllhost.exe' AND CommandLine LIKE '%$targetAppId%'"
        if ($surrogate) {
            $pidFound = $surrogate.ProcessId
            $procName = "dllhost.exe (COM Surrogate)"
        }
        # 케이스 2: EXE (독립 프로세스)
        else {
            $exeName = [System.IO.Path]::GetFileName($selected.FilePath)
            if ($exeName -and $exeName -ne "No File Path Found") {
                # 이름이 일치하는 프로세스 중 방금 막 생성된 가장 최신 프로세스를 찾음
                $exeProc = Get-CimInstance Win32_Process -Filter "Name = '$exeName'" | Sort-Object CreationDate -Descending | Select-Object -First 1
                if ($exeProc) {
                    $pidFound = $exeProc.ProcessId
                    $procName = $exeProc.Name
                }
            }
        }

        if ($pidFound) {
            Write-Host "==========================================" -ForegroundColor Magenta
            Write-Host "🎯 런타임 추적 결과" -ForegroundColor Magenta
            Write-Host " - Process Name : $procName"
            Write-Host " - Process ID   : $pidFound"
            Write-Host " - Identity     : $($selected.Identity)"
            Write-Host "==========================================" -ForegroundColor Magenta
        } else {
            Write-Host "[!] 객체는 성공적으로 메모리에 띄웠으나, 매핑된 활성 PID를 찾지 못했습니다 (이미 종료되었거나 In-Proc로 현재 PS에 로드됨)." -ForegroundColor Yellow
        }

    } else {
        Write-Host "[-] CoCreateInstance 실패 (HRESULT: 0x$($hr.ToString('X8')))" -ForegroundColor Red
        Write-Host "    (권한 부족, 세션 미존재, 또는 시스템 보호로 인한 거부)" -ForegroundColor DarkGray
    }
} else {
    Write-Host "[!] 선택을 취소했습니다." -ForegroundColor Yellow
}