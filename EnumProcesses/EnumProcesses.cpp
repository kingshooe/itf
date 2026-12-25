
#include <iostream>
#include <windows.h>
#include <psapi.h>
#include <memory> // for unique_ptr<>
#include <wil\resource.h>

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

int main()
{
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
    int Version = 2;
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

    getchar();
}
