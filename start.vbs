Set WshShell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")

currentDir = fso.GetParentFolderName(WScript.ScriptFullName)
appDir = WshShell.ExpandEnvironmentStrings("%LOCALAPPDATA%") & "\P2PDeskApp"
dataDir = WshShell.ExpandEnvironmentStrings("%LOCALAPPDATA%") & "\P2PDeskData"

' Создаем постоянную папку и копируем туда index.html, чтобы он не пропал после очистки Temp
If Not fso.FolderExists(appDir) Then
    fso.CreateFolder(appDir)
End If
fso.CopyFile currentDir & "\index.html", appDir & "\index.html", True

htmlPath = "file:///" & Replace(appDir, "\", "/") & "/index.html"

' Поиск установленного браузера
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

' Запускаем браузер (True в конце не дает IExpress удалить файлы раньше времени)
If selectedBrowser <> "" Then
    cmd = selectedBrowser & " --app=""" & htmlPath & """ --window-size=1000,700 --user-data-dir=""" & dataDir & """ --unsafely-treat-insecure-origin-as-secure=""file://"" --use-fake-ui-for-media-stream"
    WshShell.Run cmd, 0, True
Else
    WshShell.Run """" & htmlPath & """", 1, True
End If
