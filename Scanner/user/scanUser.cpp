#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <process.h>
#include <fltuser.h>
#include <string.h>
#pragma comment(lib, "ws2_32.lib")
#include <unordered_set>
#include <string>
#include <mutex>
#include <Softpub.h>
#include <wintrust.h>
#pragma comment(lib, "wintrust.lib")
#include <winevt.h>
#pragma comment(lib, "wevtapi.lib")
#include "scanuk.h"
#include "scanuser.h"
#include <unordered_map>


char g_ScanUserPath[MAX_PATH] = { 0 };
char g_MlServerPath[MAX_PATH] = { 0 };
char g_GuiPath[MAX_PATH] = { 0 };

void InitSelfPaths() {
    GetModuleFileNameA(NULL, g_ScanUserPath, MAX_PATH);

    lstrcpyA(g_MlServerPath, g_ScanUserPath);
    char* lastSlash1 = strrchr(g_MlServerPath, '\\');
    if (lastSlash1 != NULL) {
        *lastSlash1 = '\0';
        lstrcatA(g_MlServerPath, "\\ml_server.exe");
    }

    lstrcpyA(g_GuiPath, g_ScanUserPath);
    char* lastSlash2 = strrchr(g_GuiPath, '\\');
    if (lastSlash2 != NULL) {
        *lastSlash2 = '\0';
        lstrcatA(g_GuiPath, "\\AntivirusGUI.exe");
    }
}



BOOL EndsWithExe(const char* path) {
    size_t len = strlen(path);
    if (len < 4) return FALSE;
    return (_stricmp(path + len - 4, ".exe") == 0);
}

struct WhitelistEntry {
    FILETIME mtime;
    DWORD fileSizeLow;
    DWORD fileSizeHigh;
    DWORD fileIdLow;
    DWORD fileIdHigh;
};

BOOL GetFileInfoFast(const char* path, FILETIME* ft, DWORD* sizeL, DWORD* sizeH, DWORD* idL, DWORD* idH) {
    HANDLE hFile = CreateFileA(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return FALSE;
    BY_HANDLE_FILE_INFORMATION fileInfo;
    if (GetFileInformationByHandle(hFile, &fileInfo)) {
        *ft = fileInfo.ftLastWriteTime;
        *sizeL = fileInfo.nFileSizeLow;
        *sizeH = fileInfo.nFileSizeHigh;
        *idL = fileInfo.nFileIndexLow;
        *idH = fileInfo.nFileIndexHigh;
        CloseHandle(hFile);
        return TRUE;
    }
    CloseHandle(hFile);
    return FALSE;
}

std::unordered_map<std::string, WhitelistEntry> g_Whitelist;
std::mutex g_WhitelistMutex;

void ReloadWhitelistFromRegistry() {
    std::lock_guard<std::mutex> lock(g_WhitelistMutex);
    g_Whitelist.clear();

    HKEY hKey;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\EmberAV\\Exclusions", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        DWORD index = 0;
        char valueName[MAX_PATH];
        DWORD valueNameSize = MAX_PATH;
        DWORD type;

        while (RegEnumValueA(hKey, index, valueName, &valueNameSize, NULL, &type, NULL, NULL) == ERROR_SUCCESS) {
            char lowerPath[MAX_PATH];
            lstrcpyA(lowerPath, valueName);
            CharLowerA(lowerPath);

            FILETIME ft = { 0 };
            DWORD sL = 0, sH = 0, idL = 0, idH = 0;

            GetFileInfoFast(lowerPath, &ft, &sL, &sH, &idL, &idH);

            WhitelistEntry entry = { ft, sL, sH, idL, idH };
            g_Whitelist[lowerPath] = entry; 

            index++;
            valueNameSize = MAX_PATH; 
        }
        RegCloseKey(hKey);
    }
    printf("[*] Whitelist secured & synced. Items: %zu\n", g_Whitelist.size());
}

DWORD WINAPI WhitelistMonitorThread(LPVOID lpParam) {
    HKEY hKey;
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\EmberAV\\Exclusions", 0, NULL, REG_OPTION_NON_VOLATILE, KEY_NOTIFY | KEY_READ | KEY_WRITE, NULL, &hKey, NULL) != ERROR_SUCCESS) {
        printf("[-] Failed to access Registry for Whitelist.\n");
        return 1;
    }

    ReloadWhitelistFromRegistry();

    HANDLE hEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
    while (TRUE) {
        if (RegNotifyChangeKeyValue(hKey, TRUE, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET, hEvent, TRUE) == ERROR_SUCCESS) {
            WaitForSingleObject(hEvent, INFINITE);
            ReloadWhitelistFromRegistry();
            ResetEvent(hEvent);
        }
        else {
            Sleep(1000);
        }
    }
    RegCloseKey(hKey);
    CloseHandle(hEvent);
    return 0;
}

BOOL IsFileExcluded(const char* filepath, FILETIME currMtime, DWORD currSizeL, DWORD currSizeH, DWORD currIdL, DWORD currIdH) {
    char lowerPath[MAX_PATH];
    lstrcpyA(lowerPath, filepath);
    CharLowerA(lowerPath);

    std::lock_guard<std::mutex> lock(g_WhitelistMutex);
    auto it = g_Whitelist.find(lowerPath);

    if (it != g_Whitelist.end()) {

        if (it->second.fileSizeLow == 0 && it->second.fileIdLow == 0) {
            it->second.mtime = currMtime;
            it->second.fileSizeLow = currSizeL;
            it->second.fileSizeHigh = currSizeH;
            it->second.fileIdLow = currIdL;
            it->second.fileIdHigh = currIdH;
            return TRUE;
        }

        if (CompareFileTime(&it->second.mtime, &currMtime) == 0 &&
            it->second.fileSizeLow == currSizeL &&
            it->second.fileSizeHigh == currSizeH &&
            it->second.fileIdLow == currIdL &&
            it->second.fileIdHigh == currIdH)
        {
            return TRUE; 
        }
        else {
            printf("[WARNING] Whitelist Spoofing Detected for: %s! Ignoring whitelist.\n", filepath);
            return FALSE;
        }
    }
    return FALSE;
}

std::mutex g_LogMutex;

void WriteEventLog(const char* action, const char* filepath) {
    std::lock_guard<std::mutex> lock(g_LogMutex); 

    CreateDirectoryA("C:\\AV_Quarantine", NULL);
    FILE* file = fopen("C:\\AV_Quarantine\\edr_events.log", "a");
    if (file) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        fprintf(file, "[%02d.%02d.%04d %02d:%02d:%02d] [%s] %s\n",
            st.wDay, st.wMonth, st.wYear, st.wHour, st.wMinute, st.wSecond,
            action, filepath);
        fclose(file);
    }
}

DWORD ExtractPidFromXml(LPCWSTR xml) {
    LPCWSTR pidTag = L"<Data Name=\"ProcessId\">";
    LPCWSTR pidStart = wcsstr(xml, pidTag);
    if (pidStart) {
        pidStart += wcslen(pidTag);
        return (DWORD)_wtoi(pidStart);
    }
    return 0;
}

void CheckBehaviorAndKill(LPCWSTR xml) {
    size_t len = wcslen(xml);
    if (len == 0) return;

    LPWSTR xmlLower = (LPWSTR)malloc((len + 1) * sizeof(WCHAR));
    if (!xmlLower) return;
    wcscpy_s(xmlLower, len + 1, xml);
    _wcslwr_s(xmlLower, len + 1);

    LPCWSTR imgTag = L"name='image'>";
    LPCWSTR imgStart = wcsstr(xmlLower, imgTag);
    if (!imgStart) imgStart = wcsstr(xmlLower, L"name=\"image\">");
    
    if (imgStart) {
        LPCWSTR valStart = wcsstr(imgStart, L">");
        if (valStart) {
            LPCWSTR valEnd = wcsstr(valStart + 1, L"<");
            if (valEnd && (valEnd - valStart - 1) < MAX_PATH) {
                WCHAR wImagePath[MAX_PATH] = { 0 };
                wcsncpy_s(wImagePath, MAX_PATH, valStart + 1, valEnd - valStart - 1);

                char imagePathA[MAX_PATH] = { 0 };
                WideCharToMultiByte(CP_UTF8, 0, wImagePath, -1, imagePathA, MAX_PATH - 1, NULL, NULL);

                FILETIME currentMtime = { 0 };
                DWORD sizeL = 0, sizeH = 0, idL = 0, idH = 0;

                if (GetFileInfoFast(imagePathA, &currentMtime, &sizeL, &sizeH, &idL, &idH)) {
                    if (IsFileExcluded(imagePathA, currentMtime, sizeL, sizeH, idL, idH)) {
                        free(xmlLower);
                        return;
                    }
                }
            }
        }
    }

    BOOL isThreat = FALSE;
    LPCWSTR threatName = L"Unknown Threat";


    if ((wcsstr(xmlLower, L"vssadmin") && wcsstr(xmlLower, L"delete shadows")) ||
        (wcsstr(xmlLower, L"wmic") && wcsstr(xmlLower, L"shadowcopy delete")) ||
        (wcsstr(xmlLower, L"wbadmin") && wcsstr(xmlLower, L"delete catalog")) ||
        (wcsstr(xmlLower, L"bcdedit") && wcsstr(xmlLower, L"recoveryenabled") && wcsstr(xmlLower, L"no")))
    {
        isThreat = TRUE;
        threatName = L"Ransomware Behavior (Inhibit System Recovery) [T1490]";
    }

    else if ((wcsstr(xmlLower, L"procdump") && wcsstr(xmlLower, L"-ma") && wcsstr(xmlLower, L"lsass")) ||
        (wcsstr(xmlLower, L"rundll32") && wcsstr(xmlLower, L"comsvcs.dll") && wcsstr(xmlLower, L"minidump")))
    {
        isThreat = TRUE;
        threatName = L"Credential Dumping (LSASS Memory Dump) [T1003.001]";
    }

    else if ((wcsstr(xmlLower, L"wevtutil") && wcsstr(xmlLower, L"cl ") && (wcsstr(xmlLower, L"system") || wcsstr(xmlLower, L"security"))) ||
        (wcsstr(xmlLower, L"set-mppreference") && wcsstr(xmlLower, L"disablerealtimemonitoring")))
    {
        isThreat = TRUE;
        threatName = L"Defense Evasion (Clear Logs / Disable AV) [T1562.001]";
    }

    else if ((wcsstr(xmlLower, L"certutil") && wcsstr(xmlLower, L"urlcache") && wcsstr(xmlLower, L"split")) ||
        (wcsstr(xmlLower, L"bitsadmin") && wcsstr(xmlLower, L"/transfer")))
    {
        isThreat = TRUE;
        threatName = L"Ingress Tool Transfer (LOLBin Downloader) [T1105]";
    }

    else if ((wcsstr(xmlLower, L"regsvr32") && wcsstr(xmlLower, L"/i:http")) ||
        (wcsstr(xmlLower, L"mshta") && (wcsstr(xmlLower, L"http://") || wcsstr(xmlLower, L"https://"))))
    {
        isThreat = TRUE;
        threatName = L"Proxy Execution (Fileless Script/Payload) [T1218]";
    }

    else if (wcsstr(xmlLower, L"reg.exe") && wcsstr(xmlLower, L"add") && wcsstr(xmlLower, L"currentversion\\run"))
    {
        isThreat = TRUE;
        threatName = L"Persistence (Registry Run Key Modification) [T1547.001]";
    }

    else if (wcsstr(xmlLower, L"bcdedit") && wcsstr(xmlLower, L"safeboot"))
    {
        isThreat = TRUE;
        threatName = L"Ransomware Behavior (Safe Mode Boot Forced) [T1490]";
    }

    else if ((wcsstr(xmlLower, L"net.exe") || wcsstr(xmlLower, L"net1.exe") || wcsstr(xmlLower, L"taskkill.exe")) &&
        (wcsstr(xmlLower, L"stop ") || wcsstr(xmlLower, L"/im ")) &&
        (wcsstr(xmlLower, L"sql") || wcsstr(xmlLower, L"exchange") || wcsstr(xmlLower, L"vss")))
    {
        isThreat = TRUE;
        threatName = L"Ransomware Behavior (Killing DB/Backup Services) [T1489]";
    }

    else if (wcsstr(xmlLower, L"powershell.exe") || wcsstr(xmlLower, L"pwsh.exe"))
    {
        if (wcsstr(xmlLower, L"-enc") ||
            wcsstr(xmlLower, L"-encodedcommand") ||
            wcsstr(xmlLower, L"downloadstring") ||
            wcsstr(xmlLower, L"invoke-webrequest") ||
            wcsstr(xmlLower, L"-windowstyle hidden") ||
            wcsstr(xmlLower, L"-w hidden"))
        {
            isThreat = TRUE;
            threatName = L"Suspicious PowerShell Execution (Obfuscation/Downloader) [T1059.001]";
        }
    }

    if (isThreat) {
        LPCWSTR pidTag = L"name='processid'>";
        LPCWSTR pidStart = wcsstr(xmlLower, pidTag);
        if (!pidStart) pidStart = wcsstr(xmlLower, L"name=\"processid\">");

        DWORD pid = 0;
        if (pidStart) {
            LPCWSTR valStart = wcsstr(pidStart, L">");
            if (valStart) pid = (DWORD)_wtoi(valStart + 1);
        }

        if (pid > 0) {
            wprintf(L"\n[BEHAVIOR BLOCKED] %s\n", threatName);

            HANDLE hProcess = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
            if (hProcess) {
                TerminateProcess(hProcess, 1);
                CloseHandle(hProcess);
                wprintf(L"[+] Process PID=%lu terminated successfully.\n", pid);

                FILE* logFile = _wfopen(L"C:\\AV_Quarantine\\edr_events.log", L"a, ccs=UTF-8");
                if (logFile) {
                    SYSTEMTIME st;
                    GetLocalTime(&st);
                    fwprintf(logFile, L"[%02d.%02d.%04d %02d:%02d:%02d] [BLOCKED (Dynamic)] %s (PID: %lu)\n",
                        st.wDay, st.wMonth, st.wYear, st.wHour, st.wMinute, st.wSecond, threatName, pid);
                    fclose(logFile);
                }

            }
            else {
                wprintf(L"[-] ERROR: Could not terminate PID=%lu. Access Denied.\n", pid);
            }
        }
    }

    free(xmlLower);
}


DWORD WINAPI SysmonCallback(EVT_SUBSCRIBE_NOTIFY_ACTION action, PVOID pContext, EVT_HANDLE hEvent) {
    if (action == EvtSubscribeActionDeliver) {
        DWORD bufferSize = 0;
        EvtRender(NULL, hEvent, EvtRenderEventXml, bufferSize, NULL, &bufferSize, NULL);
        if (GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
            LPWSTR buffer = (LPWSTR)malloc(bufferSize);
            if (buffer) {
                EvtRender(NULL, hEvent, EvtRenderEventXml, bufferSize, buffer, &bufferSize, NULL);
                CheckBehaviorAndKill(buffer);
                free(buffer);
            }
        }
    }
    return ERROR_SUCCESS;
}

CRITICAL_SECTION csInFlight;
char InFlightFiles[64][MAX_PATH] = { 0 };

BOOL TryAddInFlight(const char* path) {
    EnterCriticalSection(&csInFlight);
    int emptyIdx = -1;
    for (int i = 0; i < 64; i++) {
        if (lstrcmpiA(InFlightFiles[i], path) == 0) {
            LeaveCriticalSection(&csInFlight);
            return FALSE;
        }
        if (emptyIdx == -1 && InFlightFiles[i][0] == 0) emptyIdx = i;
    }
    if (emptyIdx != -1) {
        lstrcpyA(InFlightFiles[emptyIdx], path);
        LeaveCriticalSection(&csInFlight);
        return TRUE;
    }
    LeaveCriticalSection(&csInFlight);
    return FALSE;
}

void RemoveFromFlight(const char* path) {
    EnterCriticalSection(&csInFlight);
    for (int i = 0; i < 64; i++) {
        if (lstrcmpiA(InFlightFiles[i], path) == 0) {
            InFlightFiles[i][0] = 0;
            break;
        }
    }
    LeaveCriticalSection(&csInFlight);
}

CRITICAL_SECTION csCache;
struct CacheEntry {
    char path[MAX_PATH];
    ULONGLONG timestamp;
    FILETIME mtime;
    DWORD fileSizeLow, fileSizeHigh;
    DWORD fileIdLow, fileIdHigh;
    BOOL isThreat;
};
CacheEntry g_Cache[2048] = { 0 };

BOOL GetCachedVerdict(const char* path, FILETIME currentMtime, DWORD currSizeL, DWORD currSizeH, DWORD currIdL, DWORD currIdH, BOOL* outIsThreat) {
    EnterCriticalSection(&csCache);
    ULONGLONG now = GetTickCount64();
    for (int i = 0; i < 128; i++) {
        if (g_Cache[i].path[0] && lstrcmpiA(g_Cache[i].path, path) == 0) {
            if (now - g_Cache[i].timestamp < 600000) {
                if (CompareFileTime(&g_Cache[i].mtime, &currentMtime) == 0 &&
                    g_Cache[i].fileSizeLow == currSizeL && g_Cache[i].fileSizeHigh == currSizeH &&
                    g_Cache[i].fileIdLow == currIdL && g_Cache[i].fileIdHigh == currIdH) {
                    *outIsThreat = g_Cache[i].isThreat;
                    LeaveCriticalSection(&csCache);
                    return TRUE;
                }
            }
        }
    }
    LeaveCriticalSection(&csCache);
    return FALSE;
}

void SaveToCache(const char* path, FILETIME mtime, DWORD sizeL, DWORD sizeH, DWORD idL, DWORD idH, BOOL isThreat) {
    EnterCriticalSection(&csCache);
    ULONGLONG now = GetTickCount64();
    int replaceIdx = 0;
    ULONGLONG oldestTime = now;
    for (int i = 0; i < 128; i++) {
        if (g_Cache[i].path[0] == 0) { replaceIdx = i; break; }
        if (g_Cache[i].timestamp < oldestTime) { oldestTime = g_Cache[i].timestamp; replaceIdx = i; }
    }
    lstrcpyA(g_Cache[replaceIdx].path, path);
    g_Cache[replaceIdx].timestamp = now;
    g_Cache[replaceIdx].mtime = mtime;
    g_Cache[replaceIdx].fileSizeLow = sizeL;
    g_Cache[replaceIdx].fileSizeHigh = sizeH;
    g_Cache[replaceIdx].fileIdLow = idL;
    g_Cache[replaceIdx].fileIdHigh = idH;
    g_Cache[replaceIdx].isThreat = isThreat;
    LeaveCriticalSection(&csCache);
}

BOOL IsFileSigned(const char* FilePath) {
    wchar_t wPath[MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, FilePath, -1, wPath, MAX_PATH);
    WINTRUST_FILE_INFO fileData = { 0 };
    fileData.cbStruct = sizeof(WINTRUST_FILE_INFO);
    fileData.pcwszFilePath = wPath;
    WINTRUST_DATA trustData = { 0 };
    trustData.cbStruct = sizeof(WINTRUST_DATA);
    trustData.dwUIChoice = WTD_UI_NONE;
    trustData.fdwRevocationChecks = WTD_REVOKE_NONE;
    trustData.dwUnionChoice = WTD_CHOICE_FILE;
    trustData.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_USE_IE4_TRUST_FLAG;
    trustData.pFile = &fileData;
    trustData.dwStateAction = WTD_STATEACTION_VERIFY;
    GUID actionId = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG lRes = WinVerifyTrust(NULL, &actionId, &trustData);
    trustData.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(NULL, &actionId, &trustData);
    return (lRes == ERROR_SUCCESS);
}

BOOL CheckFileWithMLServer(const char* FilePath) {
    char pipeName[] = "\\\\.\\pipe\\EmberMLPipe";
    char verdict = 1; 
    DWORD bytesRead;
    BOOL success = CallNamedPipeA(
        pipeName,
        (LPVOID)FilePath,
        (DWORD)strlen(FilePath),
        &verdict,
        1,
        &bytesRead,
        2000
    );
    if (!success) {
        printf("[-] ML Server offline, giving access: %s\n", FilePath);
        return FALSE;
    }
    return (verdict == 1);
}

DWORD WINAPI GuiPipeServerThread(LPVOID lpParam) {
    printf("[GUI] Pipe server started.\n");
    while (1) {
        HANDLE hPipe = CreateNamedPipeA(
            "\\\\.\\pipe\\EdrGUIPipe",
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            512, 512, 0, NULL);

        if (hPipe == INVALID_HANDLE_VALUE) break;
        BOOL connected = ConnectNamedPipe(hPipe, NULL) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);

        if (connected) {
            char filePath[MAX_PATH] = { 0 };
            DWORD cbRead;
            BOOL fSuccess = ReadFile(hPipe, filePath, MAX_PATH - 1, &cbRead, NULL);
            if (fSuccess && cbRead > 0) {

                BOOL isThreat = FALSE;

                if (EndsWithExe(filePath)) {
                    FILETIME currentMtime = { 0 };
                    DWORD sizeL = 0, sizeH = 0, idL = 0, idH = 0;
                    BOOL hasInfo = GetFileInfoFast(filePath, &currentMtime, &sizeL, &sizeH, &idL, &idH);


                    if (hasInfo && IsFileExcluded(filePath, currentMtime, sizeL, sizeH, idL, idH)) {
                        isThreat = FALSE;
                    }

                    else if (IsFileSigned(filePath)) {
                        isThreat = FALSE;
                    }

                    else {
                        isThreat = CheckFileWithMLServer(filePath);
                    }
                }
                else {
                    isThreat = FALSE; 
                }

                BYTE reply = isThreat ? 1 : 0;
                DWORD cbWritten;
                WriteFile(hPipe, &reply, 1, &cbWritten, NULL);
            }
            DisconnectNamedPipe(hPipe);
        }
        CloseHandle(hPipe);
    }
    return 0;
}


typedef struct _SCANNER_THREAD_CONTEXT {
    HANDLE Port;
    HANDLE Completion;
} SCANNER_THREAD_CONTEXT, * PSCANNER_THREAD_CONTEXT;

void QuarantineFile(const char* originalPath) {
    WIN32_FILE_ATTRIBUTE_DATA fileInfo;
    if (GetFileAttributesExA(originalPath, GetFileExInfoStandard, &fileInfo)) {
        if (fileInfo.nFileSizeLow == 0 && fileInfo.nFileSizeHigh == 0) return;
    }
    else {
        return;
    }

    CreateDirectoryA("C:\\AV_Quarantine", NULL);

    const char* fileName = strrchr(originalPath, '\\');
    if (!fileName) fileName = originalPath;
    else fileName++;

    char quarantinePath[MAX_PATH];
    char metaPath[MAX_PATH];
    sprintf_s(quarantinePath, "C:\\AV_Quarantine\\%s.locked", fileName);
    sprintf_s(metaPath, "C:\\AV_Quarantine\\%s.meta", fileName);

    FILE* metaFile = fopen(metaPath, "w");
    if (metaFile) {
        fprintf(metaFile, "%s", originalPath);
        fclose(metaFile);
    }

    for (int i = 0; i < 5; i++) {
        if (MoveFileExA(originalPath, quarantinePath, MOVEFILE_REPLACE_EXISTING)) {
            printf("[!!!] QUARANTINED: %s -> %s\n", originalPath, quarantinePath);
            break;
        }
        Sleep(200);
    }
}


DWORD ScannerWorker(_In_ PSCANNER_THREAD_CONTEXT Context) {
    PSCANNER_NOTIFICATION notification;
    SCANNER_REPLY_MESSAGE replyMessage;
    PSCANNER_MESSAGE message;
    LPOVERLAPPED pOvlp;
    DWORD outSize;
    ULONG_PTR key;

    while (GetQueuedCompletionStatus(Context->Completion, &outSize, &key, &pOvlp, INFINITE)) {
        message = CONTAINING_RECORD(pOvlp, SCANNER_MESSAGE, Ovlp);
        notification = &message->Notification;
        BOOL isThreat = FALSE;
        char filepath[MAX_PATH] = { 0 };

        if (notification->BytesToScan > 0) {
            WideCharToMultiByte(CP_UTF8, 0, (LPCWCH)notification->Contents, notification->BytesToScan / sizeof(WCHAR), filepath, MAX_PATH - 1, NULL, NULL);

            if (lstrcmpiA(filepath, g_ScanUserPath) == 0 ||
                lstrcmpiA(filepath, g_MlServerPath) == 0 ||
                lstrcmpiA(filepath, g_GuiPath) == 0) {
                isThreat = FALSE;
            }
         
            else if (EndsWithExe(filepath)) {

                FILETIME currentMtime = { 0 };
                DWORD sizeL = 0, sizeH = 0, idL = 0, idH = 0;
                BOOL hasInfo = GetFileInfoFast(filepath, &currentMtime, &sizeL, &sizeH, &idL, &idH);

                if (hasInfo && sizeL == 0 && sizeH == 0) {
                    isThreat = FALSE;
                }
                else {
                    if (hasInfo && IsFileExcluded(filepath, currentMtime, sizeL, sizeH, idL, idH)) {
                        printf("[ALLOW] User Whitelist: %s\n", filepath);
                        isThreat = FALSE;
                    }
                    else if (hasInfo && GetCachedVerdict(filepath, currentMtime, sizeL, sizeH, idL, idH, &isThreat)) {
                    }
                    else if (TryAddInFlight(filepath)) {

                        if (IsFileSigned(filepath)) {
                            printf("[ALLOW] Signed: %s\n", filepath);
                            isThreat = FALSE;
                        }
                        else {
                            printf("[ANALYZING] ML check: %s\n", filepath);
                            isThreat = CheckFileWithMLServer(filepath);
                        }

                        if (hasInfo) {
                            SaveToCache(filepath, currentMtime, sizeL, sizeH, idL, idH, isThreat);
                        }
                        RemoveFromFlight(filepath);
                    }
                }
            }
        }

        replyMessage.ReplyHeader.Status = 0;
        replyMessage.ReplyHeader.MessageId = message->MessageHeader.MessageId;
        replyMessage.Reply.SafeToOpen = !isThreat;

        FilterReplyMessage(Context->Port, (PFILTER_REPLY_HEADER)&replyMessage, sizeof(replyMessage));

        if (isThreat) {
            WriteEventLog("BLOCKED (ML/Behavior)", filepath);
            QuarantineFile(filepath);
        }

        memset(&message->Ovlp, 0, sizeof(OVERLAPPED));
        FilterGetMessage(Context->Port, &message->MessageHeader, FIELD_OFFSET(SCANNER_MESSAGE, Ovlp), &message->Ovlp);
    }
    return 0;
}

int _cdecl main() {
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    DWORD prev_mode;
    GetConsoleMode(hIn, &prev_mode);
    SetConsoleMode(hIn, prev_mode & ~ENABLE_QUICK_EDIT_MODE);
    SetConsoleOutputCP(CP_UTF8);

    InitSelfPaths();
    InitializeCriticalSection(&csInFlight);
    InitializeCriticalSection(&csCache);

    CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)WhitelistMonitorThread, NULL, 0, NULL);

    EVT_HANDLE hSysmon = EvtSubscribe(
        NULL, NULL, L"Microsoft-Windows-Sysmon/Operational",
        L"*[System[(EventID=1)]]", NULL, NULL,
        (EVT_SUBSCRIBE_CALLBACK)SysmonCallback, EvtSubscribeToFutureEvents);
    if (!hSysmon) {
        printf("[-] Sysmon not found, dynamic analysis disabled.\n");
    }
    else {
        printf("[+] Dynamic behavior engine (Sysmon) active.\n");
    }

    HANDLE hGuiThread = CreateThread(NULL, 0, GuiPipeServerThread, NULL, 0, NULL);
    if (!hGuiThread) {
        printf("[-] Failed to start GUI pipe server.\n");
    }

    HANDLE port, completion;
    PSCANNER_MESSAGE messages = (PSCANNER_MESSAGE)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 10 * sizeof(SCANNER_MESSAGE));
    SCANNER_THREAD_CONTEXT context;

    printf("[*] EDR Agent initializing...\n");
    if (IS_ERROR(FilterConnectCommunicationPort(ScannerPortName, 0, NULL, 0, NULL, &port))) {
        printf("[ERROR] Cannot connect to kernel driver, load scanner.sys first.\n");
        return 1;
    }

    completion = CreateIoCompletionPort(port, NULL, 0, 5);
    context.Port = port; context.Completion = completion;

    for (int i = 0; i < 5; i++) {
        CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)ScannerWorker, &context, 0, NULL);
    }
    for (int j = 0; j < 10; j++) {
        memset(&messages[j].Ovlp, 0, sizeof(OVERLAPPED));
        FilterGetMessage(port, &messages[j].MessageHeader, FIELD_OFFSET(SCANNER_MESSAGE, Ovlp), &messages[j].Ovlp);
    }

    printf("[+] EDR Fully armed. Static + Dynamic shield active.\n");
    while (1) Sleep(1000);

    if (hSysmon) EvtClose(hSysmon);
    DeleteCriticalSection(&csInFlight);
    DeleteCriticalSection(&csCache);
    HeapFree(GetProcessHeap(), 0, messages);
    return 0;
}