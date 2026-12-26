
#include <iostream>
#include <windows.h>
#include <psapi.h>
#include <memory> // for unique_ptr<>
#include <wil\resource.h>
#include <tlhelp32.h>
#include <wtsapi32.h>
#include <atlstr.h>
#include <atltime.h>

#pragma comment (lib, "wtsapi32.lib")

CString GetUserNameFromSid(PSID sid) {
    if (sid == nullptr)
        return L"";
    WCHAR name[128], domain[64];
    DWORD len = _countof(name);
    DWORD domainLen = _countof(domain);
    SID_NAME_USE use;
    if (!::LookupAccountSid(nullptr, sid, name, &len, domain, &domainLen, &use))
        return L"";
    return CString(domain) + L"\\" + name;
}

bool EnumerateProcesses1() {
    PWTS_PROCESS_INFO info;
    DWORD count;

    if (!::WTSEnumerateProcesses(WTS_CURRENT_SERVER_HANDLE, 0, 1, &info, &count))
        return false;

    for (DWORD i = 0; i < count; i++) {
        auto pi = info + i;
        printf("\n (%d) PID: %5d (SessionID: %d) (User: %ws) %ws",
            i,pi->ProcessId, pi->SessionId,
            (PCWSTR)GetUserNameFromSid(pi->pUserSid), pi->pProcessName);
    }
    ::WTSFreeMemory(info);

    return true;
}

bool EnableDebugPrivilege() {
    wil::unique_handle hToken;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES,
        hToken.addressof()))
        return false;
    TOKEN_PRIVILEGES tp;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!::LookupPrivilegeValue(nullptr, SE_DEBUG_NAME, &tp.Privileges[0].Luid))
        return false;
    if (!::AdjustTokenPrivileges(hToken.get(), FALSE, &tp, sizeof(tp),
        nullptr, nullptr))
        return false;
    return ::GetLastError() == ERROR_SUCCESS;
}

CString GetCpuTime(PWTS_PROCESS_INFO_EX pi) {
    auto totalTime = pi->KernelTime.QuadPart + pi->UserTime.QuadPart;
    return CTimeSpan(totalTime / 10000000LL).Format(L"%D:%H:%M:%S");
}

// 含有句柄数与线程数
bool EnumerateProcesses2() {
    PWTS_PROCESS_INFO_EX info;
    DWORD count;
    DWORD level = 1;
    // extended info
    if (!::WTSEnumerateProcessesEx(WTS_CURRENT_SERVER_HANDLE, &level,
        WTS_ANY_SESSION, (PWSTR*)&info, &count))
        return false;
    for (DWORD i = 0; i < count; i++) {
        auto pi = info + i;
        printf("\n(%d)PID: %5d (SessionID: %d) (ThreadCount: %3d) (HandleCount: %4d) (CPU Time: %ws) (DonmainT: %ws) %ws",
            i, pi->ProcessId, pi->SessionId, pi->NumberOfThreads, pi->HandleCount,
            (PCWSTR)GetCpuTime(pi),
            (PCWSTR)GetUserNameFromSid(pi->pUserSid), pi->pProcessName);
    }
    ::WTSFreeMemoryEx(WTSTypeProcessInfoLevel1, info, count);
    return true;
}

int main()
{
    //EnumerateProcesses1();
    EnumerateProcesses2();

    const int MaxCount = 1024;
    //DWORD pids[MaxCount];
    std::unique_ptr<DWORD[]> pids;

    EnableDebugPrivilege();

    /*
    DWORD actualSize;
    if (::EnumProcesses(pids, sizeof(pids), &actualSize)) {
        // assume actualSize < sizeof(pids)
        int count = actualSize / sizeof(DWORD);
        for (int i = 0; i < count; i++) {
            // do something with pids[i]
        }
    }
    */

    // version 2
    int Version = -1;
    if (Version == 2)
    {
        int maxCount = 256;
        
        int count = 0;
        for (;;) { // 正常情况，只会执行一次，最多执行两次
            pids = std::make_unique<DWORD[]>(maxCount); // 分配出独占的内存
            DWORD actualSize;
            if (!::EnumProcesses(pids.get(), maxCount * sizeof(DWORD), &actualSize))  //枚举出进程ID, 所有的
                break;

            count = actualSize / sizeof(DWORD);
            if (count < maxCount) // 获取到了有效的pid数据数据
                break;

            // need to resize
            maxCount *= 2;
        }

        // 处理得到的pid
        for (int i = 0; i < count; i++) {
            // do something with pids[i]
            DWORD pid = pids[i];

            // 打开一个可以查询有限信息的句柄
            HANDLE hProcess = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if (!hProcess) {
                printf("(%d) Failed to open a handle to process %d (error=%d)\n", i, pid, ::GetLastError());
                continue;
            }

            // 启动时间
            FILETIME start = { 0 }, dummy;
            ::GetProcessTimes(hProcess, &start, &dummy, &dummy, &dummy);
            SYSTEMTIME st;
            ::FileTimeToLocalFileTime(&start, &start);
            ::FileTimeToSystemTime(&start, &st);

            // 镜像文件名
            WCHAR exeName[MAX_PATH];
            DWORD size = MAX_PATH;
            BOOL result = ::QueryFullProcessImageName(hProcess, 0, exeName, &size);

            // 输出得到的信息
            printf("(%d) PID: %5d, Start: %d/%d/%d %02d:%02d:%02d Image: %ws\n",i,
                pid, st.wDay, st.wMonth, st.wYear, st.wHour, st.wMinute, st.wSecond,
                result ? exeName : L"Unknown");
        }
    }


    if (Version == 3)
    {
        HANDLE hSnapshot = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnapshot == INVALID_HANDLE_VALUE) {
            // handle error
        }

        PROCESSENTRY32 pe;
        pe.dwSize = sizeof(pe);
        if (!::Process32First(hSnapshot, &pe)) {
            // unlikely - handle error
        }

        int index = 0;

        do {
            printf("(%d) PID:%6d (PPID:%6d): %ws (Threads=%d) (Priority=%d)\n",
                index++,pe.th32ProcessID, pe.th32ParentProcessID, pe.szExeFile,
                pe.cntThreads, pe.pcPriClassBase);
        } while (::Process32Next(hSnapshot, &pe));

        ::CloseHandle(hSnapshot);
    }
    

    getchar();
}
