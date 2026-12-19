cd C:\Users\Professional\Desktop\P2PDesk

@'
Set WshShell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")

currentDir = fso.GetParentFolderName(WScript.ScriptFullName)
htmlPath = "file:///" & Replace(currentDir, "\", "/") & "/index.html"
dataDir = WshShell.ExpandEnvironmentStrings("%LOCALAPPDATA%") & "\P2PDeskData"

Dim browsers(4)
browsers(0) = "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
browsers(1) = "C:\Program Files\Microsoft\Edge\Application\msedge.exe"
browsers(2) = "C:\Program Files\Google\Chrome\Application\chrome.exe"
browsers(3) = "C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"
browsers(4) = WshShell.ExpandEnvironmentStrings("%LOCALAPPDATA%") & "\Yandex\YandexBrowser\Application\browser.exe"

selectedBrowser = ""
For Each path In browsers
    If fso.FileExists(path) Then
        selectedBrowser = """" & path & """"
        Exit For
    End If
Next

If selectedBrowser <> "" Then
    cmd = selectedBrowser & " --app=""" & htmlPath & """ --window-size=1000,700 --user-data-dir=""" & dataDir & """ --unsafely-treat-insecure-origin-as-secure=""file://"" --use-fake-ui-for-media-stream"
    WshShell.Run cmd, 0, False
Else
    WshShell.Run """" & htmlPath & """", 1, False
End If
'@ | Out-File -FilePath "start.vbs" -Encoding Default
