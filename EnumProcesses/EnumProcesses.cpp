
#include <iostream>
#include <windows.h>
#include <psapi.h>
#include <memory> // for unique_ptr<>
#include <wil\resource.h>
#include <tlhelp32.h>
#include <wtsapi32.h>
#include <atlstr.h>
#include <atltime.h>
#include <assert.h>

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

int EnumerateProcesses1_2() {
    int maxCount = 256;
    const int MaxCount = 1024;
    //DWORD pids[MaxCount];
    std::unique_ptr<DWORD[]> pids;
    int count = 0;

    EnableDebugPrivilege();
    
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
        printf("(%d) PID: %5d, Start: %d/%d/%d %02d:%02d:%02d Image: %ws\n", i,
            pid, st.wDay, st.wMonth, st.wYear, st.wHour, st.wMinute, st.wSecond,
            result ? exeName : L"Unknown");
    }

    return 0;
}

int EnumerateProcesses1_3() {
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
            index++, pe.th32ProcessID, pe.th32ParentProcessID, pe.szExeFile,
            pe.cntThreads, pe.pcPriClassBase);
    } while (::Process32Next(hSnapshot, &pe));

    ::CloseHandle(hSnapshot);

    return 0;
}

////////////////// chapter 4 Jobs ////////////////////////////////////////
bool AddProcessToJob(HANDLE hJob, DWORD pid) {
    HANDLE hProcess = ::OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, FALSE, pid);
    if (!hProcess)
        return false;
    BOOL success = ::AssignProcessToJobObject(hJob, hProcess);
    ::CloseHandle(hProcess);
    return success ? true : false;
}

HANDLE CreateSimpleProcess(PCWSTR name) {
    std::wstring sname(name);
    PROCESS_INFORMATION pi;
    STARTUPINFO si = { sizeof(si) };
    if (!::CreateProcess(nullptr, const_cast<PWSTR>(sname.data()), nullptr, nullptr,
        FALSE, CREATE_BREAKAWAY_FROM_JOB | CREATE_NEW_CONSOLE,
        nullptr, nullptr, &si, &pi))
        return nullptr;

    ::CloseHandle(pi.hThread);
    return pi.hProcess;
}
HANDLE CreateJobHierarchy() {
    auto hJob1 = ::CreateJobObject(nullptr, L"Job1");
    assert(hJob1);
    auto hProcess1 = CreateSimpleProcess(L"mspaint");
    auto success = ::AssignProcessToJobObject(hJob1, hProcess1);
    assert(success);

    auto hJob2 = ::CreateJobObject(nullptr, L"Job2");
    assert(hJob2);
    success = ::AssignProcessToJobObject(hJob2, hProcess1); // form the hierarchy
    assert(success);

    auto hProcess2 = CreateSimpleProcess(L"mstsc");
    success = ::AssignProcessToJobObject(hJob2, hProcess2);
    assert(success);

    auto hProcess3 = CreateSimpleProcess(L"cmd");
    success = ::AssignProcessToJobObject(hJob1, hProcess3);
    assert(success);
    // not bothering to close process and job 2 handles
    return hJob1;
}

int chapter1()
{
    printf("Please input ErrorNumber for  ShowErrorMessage\n");
    int message = 0;
    ::scanf_s("%d", &message);
    ::getchar();

    //int message = atoi(argv[1]);
    LPWSTR text;
    DWORD chars = ::FormatMessage(
        FORMAT_MESSAGE_ALLOCATE_BUFFER |
        // function allocates
        FORMAT_MESSAGE_FROM_SYSTEM |
        FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, message, 0,
        (LPWSTR)&text,
        // ugly cast
        0, nullptr);

    if (chars > 0) {
        char szResult[256] = { 0 };
        int len = WideCharToMultiByte(CP_ACP, 0, text, -1, NULL, 0, nullptr, nullptr);
        WideCharToMultiByte(CP_ACP, 0, text, -1, szResult, len, 0, NULL);
        printf("Message %d: %s\n", message, szResult);
        ::LocalFree(text);
    }
    else {
        printf("No such error exists\n");
    }

    return 0;
}
bool chapter4()
{
    auto hJob = CreateJobHierarchy();
    printf("Press n key to terminate parent job...\n");
    ::getchar();
    ::TerminateJobObject(hJob, 0);

    return true;
}

int chapter1_2()
{
    SYSTEM_INFO si;
    ::GetNativeSystemInfo(&si);
    printf("Number of Logical Processors: %d\n", si.dwNumberOfProcessors);
    printf("Page size: %d Bytes\n", si.dwPageSize);
    printf("Minimum process address: 0x%p\n", si.lpMinimumApplicationAddress);
    printf("Maximum process address: 0x%p\n", si.lpMaximumApplicationAddress);

#ifdef _WIN64
    printf("Processor Mask: 0x%016llX\n", si.dwActiveProcessorMask);
#else
    printf("Processor Mask: 0x%08X\n", si.dwActiveProcessorMask);
#endif
    auto sharedUserData = (BYTE*)0x7FFE0000;
    printf("Version: %d.%d.%d\n",
        *(ULONG*)(sharedUserData + 0x26c),
        // major version offset
        *(ULONG*)(sharedUserData + 0x270),
        // minor version offset
        *(ULONG*)(sharedUserData + 0x260)); // build number offset (Windows 10)

    //WCHAR path[MAX_PATH];
    //::GetFullPathName(L"c:mydata.txt", MAX_PATH, path, nullptr);

    return 0;
}

#define WM_NOTIFY_INSTANCE (WM_USER + 100)
void NotifyOtherInstance() {
    auto hWnd = ::FindWindow(nullptr, L"Single Instance");
    if (!hWnd) {
        ::MessageBox(nullptr, L"Failed to locate other instance window",
            L"Single Instance", MB_OK);
        return;
    }
    ::PostMessage(hWnd, WM_NOTIFY_INSTANCE, ::GetCurrentProcessId(), 0);
    ::ShowWindow(hWnd, SW_NORMAL);
    ::SetForegroundWindow(hWnd);
}

int chapter2_ObjectsAndHandles()
{
    HANDLE hMutex = ::CreateMutex(nullptr, FALSE, L"SingleInstanceMutex");
    if (!hMutex) {
        CString text;
        text.Format(L"Failed to create mutex (Error: %d)", ::GetLastError());
        ::MessageBox(nullptr, text, L"Single Instance", MB_OK);
        return 0;
    }

    if (::GetLastError() == ERROR_ALREADY_EXISTS) {
        NotifyOtherInstance();
        return 0;
    }

    return 0;
}

bool KillProcess(DWORD pid) {
    // open a powerful-enough handle to the process
    HANDLE hProcess = ::OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (!hProcess)
        return false;
    // now kill it with some arbitrary exit code
    BOOL success = ::TerminateProcess(hProcess, 1);
    // close the handle
    ::CloseHandle(hProcess);
    return success != FALSE;
}

int chapter3_GetEnvironmentStrings()
{
    PWSTR env = ::GetEnvironmentStrings();
    WCHAR text[8192] = { 0 };
    auto p = env;
    while (*p) {
        auto equals = wcschr(p, L'=');
        if (equals != p) {
            // eliminate empty names/values
            wcsncat_s(text, p, equals - p);
            wcscat_s(text, L": ");
            wcscat_s(text, equals + 1);
            wcscat_s(text, L"\n");
        }
        p += wcslen(p) + 1;
    }
    ::FreeEnvironmentStrings(env);

    wprintf(L"environment string:%s", text);
    return 0;
}

// HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SessionManager\Environment
int chapter3_processes(const char* env[])
{
    for (int i = 0; ; i++) {
        if (env[i] == nullptr)
            break;
        char* equals = (char*)strchr(env[i], '=');
        // change the equals to NULL
        *equals = '\0';
        printf("%s: %s\n", env[i], equals + 1);
        // for consistency, revert the equals sign
        *equals = '=';
    }

    
    return 0;
}

//////////////////////// chapter 5 threads ////////////////////////////////////
DWORD WINAPI DoWork(PVOID) {
    printf("Thread ID running DoWork: %u\n", ::GetCurrentThreadId());
    // simulate some heavy work...
    ::Sleep(3000);
    // return a result
    return 42;
}

int chapter5()
{
    HANDLE hThread = ::CreateThread(nullptr, 0, DoWork, nullptr, 0, nullptr);
    if (!hThread) {
        printf("Failed to create thread (error=%d)\n", ::GetLastError());
        return 1;
    }
    // print ID of main thread
    printf("Main thread ID: %u\n", ::GetCurrentThreadId());

    // wait for the thread to finish
    ::WaitForSingleObject(hThread, INFINITE);

    DWORD result;
    ::GetExitCodeThread(hThread, &result);
    printf("Thread done. Result: %u\n", result);

    ::CloseHandle(hThread);

    return 0;
}

struct PrimesData {
    int From, To;
    int Count;
};

bool IsPrime(int n) {
    if (n < 2)
        return false;
    if (n == 2)
        return true;
    int limit = (int)::sqrt(n);
    for (int i = 2; i <= limit; i++)
        if (n % i == 0)
            return false;
    return true;
}

DWORD WINAPI CalcPrimes(PVOID param) {
    auto data = static_cast<PrimesData*>(param);
    int from = data->From, to = data->To;
    int count = 0;
    for (int i = from; i <= to; i++)
        if (IsPrime(i))
        {
            //printf("ThreadID:%d, Found Prime:%u\n", ::GetCurrentThreadId(), i);
            count++;
        }
        
    data->Count = count;

    return count;
}

int CalcAllPrimes(int from, int to, int threads, DWORD& elapsed) {
    auto start = ::GetTickCount64();
    // allocate data for each thread
    auto data = std::make_unique<PrimesData[]>(threads);
    // allocate an array of handles
    auto handles = std::make_unique<HANDLE[]>(threads);

    int chunk = (to - from + 1) / threads;
    for (int i = 0; i < threads; i++) {
        auto& d = data[i];
        d.From = i * chunk;
        d.To = i == threads - 1 ? to : (i + 1) * chunk - 1;
        DWORD tid;
        handles[i] = ::CreateThread(nullptr, 0, CalcPrimes, &d, 0, &tid);
        assert(handles[i]);
        printf("Thread %d created. TID=%u\n", i + 1, tid);
    }

	// wait for all threads to finish
    ::WaitForMultipleObjects(threads, handles.get(), TRUE, INFINITE);

    elapsed = static_cast<DWORD>(::GetTickCount64() - start);
    FILETIME dummy, kernel, user;
    int total = 0;
    for (int i = 0; i < threads; i++) {
        ::GetThreadTimes(handles[i], &dummy, &dummy, &kernel, &user);
        int count = data[i].Count;
        printf("Thread %2d Count: %7d. Execution time: %4u msec\n",
            i + 1, count,
            (user.dwLowDateTime + kernel.dwLowDateTime) / 10000);
        total += count;
        ::CloseHandle(handles[i]);
    }
    return total;
}

int chapter5_2_find_primes()
{
    printf("Usage: PrimesCounter <from> <to> <threads>\n");

    printf("Please Input the starting number<default 3>:\n");
    int from = 3;
    ::scanf_s("%d", &from);
    ::getchar();

	printf("Please Input the ending number<default 100>:\n");
    int to = 100;
    ::scanf_s("%d", &to);
    ::getchar();
    
    printf("Please Input the number of threads<default 4>:\n");
    int threads = 4;
    ::scanf_s("%d", &threads);
    ::getchar();

    if (from < 1 || to < 1 || threads < 1 || threads > 64) {
        printf("Invalid input.\n");
        return 1;
    }

    DWORD elapsed;
    int count = CalcAllPrimes(from, to, threads, elapsed);
    printf("Total primes: %d. Elapsed: %d msec\n", count, elapsed);

    return 0;
}
int main(int argc, const char* argv[], const char* env[])
{
    int functionNum = 0;
    
    do
    {
        printf("\n ================================================ \n");
        printf("\n 0, exit\n");
        printf(" 1, chapter 1  ShowErrorMessage\n");
        printf(" 2, chapter 1.2  ShowProcessInformation\n");
        printf(" 3, chapter 3  EnumerateProcesses1\n");
        printf(" 4, chapter 3-2  EnumerateProcesses2\n");
        printf(" 5, chapter 4  Process Job Conception\n");
        printf(" 6, chapter 3  Process Environment Variables\n");
        printf(" 7, chapter 3  Get Environment Strings\n");
        printf(" 8, chapter 5  Create Thread\n");
		printf(" 9, chapter 5-2  Find Primes\n");
        printf(" 10, chapter 3-1-2  EnumerateProcesses by windows terminal services\n");
        printf(" 11, chapter 3-1-3  EnumerateProcesses by snapshot of process\n");
        
        ::scanf_s("%d", &functionNum);
        ::getchar();
        
        switch (functionNum)
        {
        case 0:
        {
            return 0;
        }
        case 1:
        {
            chapter1();
            break;
        }
        case 2:
        {
            chapter1_2();
            break;
        }
        case 3:
        {
            EnumerateProcesses1();
            break;
        }
        case 4:
        {
            EnumerateProcesses2();
            break;
        }
        case 5:
        {
            chapter4();
            break;
        }
        case 6:
        {
            chapter3_processes(env);
            break;
        }
        case 7:
        {
            chapter3_GetEnvironmentStrings();
            break;
        }
        case 8:
        {
            chapter5();
            break;
        }
        case 9:
        {
            chapter5_2_find_primes();
            break;
        }

        case 10:
        {
            EnumerateProcesses1_2();
            break;
        }

        case 11:
        {
            EnumerateProcesses1_3();
            break;
        }

        default:
        {
            printf("!!!!!!!!!!!!Invalid input!!!!!!!!!!!!!!!\n");
            break;
        }
        }

        functionNum = -1;

    } while (functionNum != 0);

    return 0;

    //const int MaxCount = 1024;
    //DWORD pids[MaxCount];
    
    //DWORD actualSize;
    //if (::EnumProcesses(pids, sizeof(pids), &actualSize)) {
    //    // assume actualSize < sizeof(pids)
    //    int count = actualSize / sizeof(DWORD);
    //    for (int i = 0; i < count; i++) {
    //        // do something with pids[i]
    //    }
    //}
}
